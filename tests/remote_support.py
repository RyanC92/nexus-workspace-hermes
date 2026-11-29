"""Shared test doubles for the native remote provider suites.

The gateway, RDP, VNC and regression modules each carried a private copy of the
same simple-websocket/TCP doubles, so a change to the transport surface meant
four edits. They live here once; suites keep only their own fixtures and
builders.
"""
import queue
import threading
import time

from simple_websocket import ConnectionClosed


class FakeWebSocket:
    """Transport double matching the simple-websocket surface the gateway uses.

    Inbound frames are preloaded; a call after they run out raises
    ConnectionClosed, which is what the gateway treats as client EOF.
    """

    def __init__(self, incoming=()):
        self.incoming = list(incoming)
        self.sent = []
        self.close_calls = []

    def send(self, data):
        self.sent.append(data)

    def receive(self, timeout=None):
        if self.incoming:
            return self.incoming.pop(0)
        raise ConnectionClosed(None, None)

    def close(self, reason=None, message=None):
        self.close_calls.append((reason, message))

    @property
    def close_code(self):
        return self.close_calls[0][0] if self.close_calls else None


#: The preloaded-inbound double under the name the RDP/VNC suites used.
RecordingWebSocket = FakeWebSocket


class FakeTCPSocket:
    """Remote TCP double; records sent bytes and close/shutdown calls."""

    def __init__(self):
        self.received = b''
        self.closed = False

    def sendall(self, data):
        self.received += data

    def recv(self, size):
        return b''

    def shutdown(self, how):
        pass

    def close(self):
        self.closed = True


class QueueWebSocket(FakeWebSocket):
    """WebSocket double backed by a queue, for real proxy-loop tests."""

    def __init__(self):
        super().__init__()
        self.incoming = queue.Queue()
        self._client_closed = threading.Event()

    def receive(self, timeout=None):
        if self._client_closed.is_set():
            raise ConnectionClosed(None, None)
        try:
            return self.incoming.get(timeout=timeout)
        except queue.Empty:
            return None

    def client_eof(self):
        self._client_closed.set()


class FakeRedis:
    """Minimal Redis-compatible double for the shared session-slot counter.

    Only the commands app.remote_gateway uses are implemented, but INCR/DECR
    are atomic exactly as the real ones are and `eval` executes the gateway's
    two Lua scripts under one lock, the way Redis runs a script: the
    concurrency tests must exercise the production gate, not a double that
    always agrees.
    """

    def __init__(self):
        # Re-entrant: eval() holds the lock and calls the public commands,
        # matching Redis running a script with no other command interleaved.
        self._lock = threading.RLock()
        self.values = {}
        self.expiries = {}

    def incr(self, name, amount=1):
        with self._lock:
            value = int(self.values.get(name, 0)) + int(amount)
            self.values[name] = value
            return value

    def decr(self, name, amount=1):
        with self._lock:
            value = int(self.values.get(name, 0)) - int(amount)
            self.values[name] = value
            return value

    def get(self, name):
        with self._lock:
            value = self.values.get(name)
            # decode_responses=True on the production client: strings, not bytes.
            return None if value is None else str(value)

    def set(self, name, value):
        with self._lock:
            self.values[name] = int(value)
            return True

    def delete(self, *names):
        removed = 0
        with self._lock:
            for name in names:
                self.expiries.pop(name, None)
                if self.values.pop(name, None) is not None:
                    removed += 1
        return removed

    def expire(self, name, seconds):
        with self._lock:
            if name not in self.values:
                return False
            self.expiries[name] = int(seconds)
            return True

    def ttl(self, name):
        with self._lock:
            if name not in self.values:
                return -2
            return self.expiries.get(name, -1)

    def eval(self, script, numkeys, *args):
        """Execute the gateway's admit/release scripts, atomically.

        The gateway deliberately uses EVAL instead of INCR then EXPIRE
        round trips; a double that only implemented the separate commands
        would test a code path production no longer has.
        """
        keys = [str(key) for key in args[:numkeys]]
        argv = list(args[numkeys:])
        if len(keys) != 1:
            raise ValueError('gateway scripts use exactly one key')
        name = keys[0]
        with self._lock:
            if 'nexus:admit-session-slot' in script:
                cap, ttl = int(argv[0]), int(argv[1])
                count = self.incr(name)
                if count > cap:
                    self.decr(name)
                    return -1
                if not self.expire(name, ttl):
                    # The script's own cleanup: undo just this increment and
                    # drop the key only when no sibling session holds a slot.
                    left = self.decr(name)
                    if left <= 0:
                        self.delete(name)
                    return -2
                return count
            if 'nexus:release-session-slot' in script:
                count = self.decr(name)
                if count < 0:
                    self.delete(name)
                    return 0
                return count
        raise NotImplementedError('unknown gateway script')

    def ping(self):
        return True

    def flushall(self):
        with self._lock:
            self.values.clear()
            self.expiries.clear()


class ExpireRefusingRedis(FakeRedis):
    """Store where INCR works but EXPIRE is refused.

    Models the failure that motivated the atomic admit script: with separate
    round trips the count stays and no TTL is ever attached. The script's own
    compensating DECR runs inside the same EVAL (there is no second round trip
    to fail), and only clears the key when no sibling session still holds a
    slot.
    """

    def expire(self, name, seconds):
        return False


class UnavailableRedis:
    """Store double that fails the way a down Redis does: every command raises."""

    def _fail(self, *args, **kwargs):
        raise ConnectionError('session store unreachable')

    incr = decr = get = set = delete = expire = ttl = ping = eval = _fail


def wait_for(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def recv_exact(sock, size, timeout=2.0):
    sock.settimeout(timeout)
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data

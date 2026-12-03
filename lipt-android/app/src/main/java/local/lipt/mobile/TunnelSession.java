// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

// One immutable transport owner per worker, even while the old worker is exiting.
final class TunnelSession<T> {
    final T uplink;
    // Attempt and readiness changes are serialized by the service main looper.
    private int attempting = -1;
    private volatile Route ready;

    static final class Route {
        final int index;
        private Route(int index) { this.index = index; }
    }

    TunnelSession(T uplink) { this.uplink = uplink; }

    boolean owns(TunnelSession<T> current) { return this == current; }

    void dial(int index) { attempting = index; ready = null; }

    void state(boolean connected) {
        ready = connected && attempting >= 0 ? new Route(attempting) : null;
    }

    Route route() { return ready; }
}

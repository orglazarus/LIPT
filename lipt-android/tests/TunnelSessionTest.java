// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

public final class TunnelSessionTest {
    public static void main(String[] args) {
        TunnelSession<String> first = new TunnelSession<>("automatic");
        first.state(true);
        assert first.route() == null;
        first.dial(0);
        first.state(true);
        TunnelSession.Route original = first.route();
        assert original.index == 0;
        first.state(false);
        assert first.route() == null;
        first.dial(1);
        first.state(true);
        TunnelSession.Route backup = first.route();
        assert backup.index == 1 && backup != original;
        first.dial(1);
        first.state(true);
        assert first.route() != backup : "same route after reconnect must invalidate an old check";
        TunnelSession<String> replacement = new TunnelSession<>("cellular");
        assert !first.owns(replacement) && !first.owns(null);
        assert replacement.owns(replacement);
        System.out.println("PASS: transport owner, fallback route and diagnostic generation");
    }
}

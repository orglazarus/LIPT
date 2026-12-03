// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.content.Context;

final class LogLabels {
    static String event(Context c,String code){
        switch (code){
            case "start": return c.getString(R.string.event_start);
            case "stop": return c.getString(R.string.event_stop);
            case "ready": return c.getString(R.string.event_ready);
            case "dial": return c.getString(R.string.event_dial);
            case "peer_identity": return c.getString(R.string.event_peer_identity);
            case "timeout": return c.getString(R.string.event_timeout);
            case "socket": return c.getString(R.string.event_socket);
            case "session_error": return c.getString(R.string.event_session_error);
            case "sample": return c.getString(R.string.event_sample);
            case "exit_check": return c.getString(R.string.event_exit_check);
            case "check_failed": return c.getString(R.string.event_check_failed);
            case "socket_bound": return c.getString(R.string.event_socket_bound);
            case "uplink_lost": return c.getString(R.string.event_uplink_lost);
            case "cellular_unavailable": return c.getString(R.string.event_cellular_unavailable);
            case "bind_failed": return c.getString(R.string.event_bind_failed);
            case "key_read_failed": return c.getString(R.string.event_key_read_failed);
            case "disconnected": return c.getString(R.string.event_disconnected);
            case "revoked": return c.getString(R.string.event_revoked);
            case "core_stopped": return c.getString(R.string.event_core_stopped);
            case "setup_failed": return c.getString(R.string.event_setup_failed);
            default: return code;
        }
    }
    static String network(Context c,String code){
        switch (code){
            case "none": return c.getString(R.string.network_none);
            case "mixed": return c.getString(R.string.network_mixed);
            case "cellular": return c.getString(R.string.network_cellular);
            case "unknown": return c.getString(R.string.network_unknown);
            case "wifi": return c.getString(R.string.network_wifi);
            case "ethernet": return c.getString(R.string.network_ethernet);
            default: return code;
        }
    }
}

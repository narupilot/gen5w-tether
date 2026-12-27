package com.nemesis.bluelinktethering;

import android.annotation.TargetApi;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.RouteInfo;
import android.os.Build;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

/** Keep classes introduced after KitKat out of the API 19 execution path. */
final class FrameworkChecks {
    private static final int MAX_NETWORKS = 128;

    static List<Check> collect(Context context) {
        List<Check> result = new ArrayList<>();
        ConnectivityManager manager = null;
        try {
            manager = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (manager == null) throw new IllegalStateException();
            NetworkInfo info = manager.getActiveNetworkInfo();
            result.add(new Check("active_network", "android_service", "ok", info == null
                    ? "active=0" : "active=1,type=" + transportName(info.getType())
                    + ",connected=" + (info.isConnected() ? 1 : 0)));
        } catch (RuntimeException error) {
            result.add(new Check("active_network", "android_service", failure(error), "active=unknown"));
        }
        // getAllNetworks() is unordered. A connected network is not necessarily the active one.
        if (Build.VERSION.SDK_INT < 23) {
            result.add(new Check("network_transport", "android_service", "unsupported", "requires_api=23"));
        } else if (manager == null) {
            result.add(new Check("network_transport", "android_service", "failed", "reason=service_unavailable"));
        } else {
            result.add(Api23.active(manager));
        }
        result.add(new Check("ap_owner", "android_service", "unsupported", "reason=not_exposed"));
        result.add(new Check("connected_clients", "android_service", "unsupported", "reason=not_exposed"));
        result.add(new Check("upstream_authorization", "android_service", "unsupported", "reason=not_exposed"));
        result.add(collectInterfaceCounts());
        String api = "api_level=" + Build.VERSION.SDK_INT;
        if (Build.VERSION.SDK_INT < 21 || manager == null) {
            result.add(new Check("android_network_api", "android_network",
                    Build.VERSION.SDK_INT < 21 ? "unsupported" : "failed", api + ",available=0"));
        } else {
            Api21.enumerate(manager, result, api);
        }
        return result;
    }

    private static String failure(Exception error) {
        return error instanceof SecurityException ? "permission_denied" : "failed";
    }

    private static Check collectInterfaceCounts() {
        int total = 0;
        int up = 0;
        int ipv4 = 0;
        int ipv6 = 0;
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null || !interfaces.hasMoreElements()) {
                return new Check("visible_interfaces", "android_framework", "failed", "reason=interfaces_unavailable");
            }
            while (interfaces.hasMoreElements() && total < 128) {
                NetworkInterface network = interfaces.nextElement();
                total++;
                if (network.isUp()) up++;
                Enumeration<InetAddress> addresses = network.getInetAddresses();
                while (addresses.hasMoreElements() && ipv4 + ipv6 < 512) {
                    InetAddress address = addresses.nextElement();
                    if (address instanceof Inet4Address) ipv4++;
                    else if (address instanceof Inet6Address) ipv6++;
                }
            }
            boolean partial = interfaces.hasMoreElements() || ipv4 + ipv6 >= 512;
            return new Check("visible_interfaces", "android_framework", partial ? "failed" : "ok", "total=" + total + ",up=" + up + ",ipv4=" + ipv4 + ",ipv6=" + ipv6);
        } catch (SocketException e) {
            return new Check("visible_interfaces", "android_framework", "failed", "total=" + total + ",up=" + up + ",ipv4=" + ipv4 + ",ipv6=" + ipv6);
        } catch (SecurityException e) {
            return new Check("visible_interfaces", "android_framework", "permission_denied", "total=" + total + ",up=" + up + ",ipv4=" + ipv4 + ",ipv6=" + ipv6);
        } catch (RuntimeException e) {
            return new Check("visible_interfaces", "android_framework", "failed", "total=" + total + ",up=" + up + ",ipv4=" + ipv4 + ",ipv6=" + ipv6);
        }
    }

    private static String transportName(int type) {
        switch (type) {
            case ConnectivityManager.TYPE_WIFI: return "Wi-Fi";
            case ConnectivityManager.TYPE_MOBILE: return "cellular";
            case ConnectivityManager.TYPE_ETHERNET: return "Ethernet";
            case ConnectivityManager.TYPE_BLUETOOTH: return "Bluetooth";
            default: return "other";
        }
    }

    @TargetApi(23)
    private static final class Api23 {
        static Check active(ConnectivityManager manager) {
            try {
                Network active = manager.getActiveNetwork();
                if (active == null) return new Check("network_transport", "android_service", "ok", "active=0");
                NetworkCapabilities c = manager.getNetworkCapabilities(active);
                if (c != null) return new Check("network_transport", "android_service", "ok", Api21.flags(c));
                return new Check("network_transport", "android_service", "failed", "reason=capabilities_unavailable");
            } catch (RuntimeException error) {
                return new Check("network_transport", "android_service", failure(error), "reason=query_failed");
            }
        }
    }

    @TargetApi(21)
    private static final class Api21 {
        static void enumerate(ConnectivityManager manager, List<Check> result, String api) {
            Network[] networks;
            try {
                networks = manager.getAllNetworks();
                if (networks == null) throw new IllegalStateException();
            } catch (RuntimeException error) {
                result.add(new Check("android_network_api", "android_network", failure(error), api + ",available=0"));
                return;
            }
            int count = Math.min(networks.length, MAX_NETWORKS);
            result.add(new Check("android_network_api", "android_network", "ok",
                    api + ",available=1,reported=" + networks.length + ",included=" + count
                    + ",truncated=" + (networks.length > count ? 1 : 0)));
            for (int i = 0; i < count; i++) {
                // network_id is a per-snapshot ordinal, never a netId or fwmark.
                String status = "ok";
                String index = "unknown";
                String indexStatus = "ok";
                String linksSummary = "links=unknown";
                String flags = "capabilities=unknown";
                try {
                    NetworkCapabilities capabilities = manager.getNetworkCapabilities(networks[i]);
                    if (capabilities == null) status = "failed";
                    else flags = flags(capabilities);
                } catch (RuntimeException error) { status = failure(error); }
                try {
                    LinkProperties links = manager.getLinkProperties(networks[i]);
                    if (links != null) {
                        int defaults = 0;
                        for (RouteInfo route : links.getRoutes()) if (route.isDefaultRoute()) defaults++;
                        linksSummary = "addresses=" + links.getLinkAddresses().size() + ",dns_records="
                                + links.getDnsServers().size() + ",default_routes=" + defaults;
                        String name = links.getInterfaceName();
                        if (name != null && !name.isEmpty()) {
                            int value = Build.VERSION.SDK_INT >= 26 ? Api26.index(name) : 0;
                            if (value <= 0) {
                                NetworkInterface iface = NetworkInterface.getByName(name);
                                if (iface != null) value = iface.getIndex();
                            }
                            if (value > 0) index = Integer.toString(value);
                        }
                    }
                } catch (RuntimeException | SocketException error) { indexStatus = failure(error); }
                if ("unknown".equals(index) && "ok".equals(indexStatus)) indexStatus = "failed";
                result.add(new Check("android_link_" + i, "android_network", indexStatus,
                        "network_id=" + i + ",ifindex=" + index + "," + linksSummary));
                result.add(new Check("android_network_" + i, "android_network", status,
                        "network_id=" + i + ",ifindex=" + index + "," + flags));
            }
        }

        private static String flags(NetworkCapabilities c) {
            StringBuilder s = new StringBuilder();
            s.append("transport_wifi=").append(flag(c, NetworkCapabilities.TRANSPORT_WIFI));
            s.append(",transport_cellular=").append(flag(c, NetworkCapabilities.TRANSPORT_CELLULAR));
            s.append(",transport_ethernet=").append(flag(c, NetworkCapabilities.TRANSPORT_ETHERNET));
            s.append(",transport_bluetooth=").append(flag(c, NetworkCapabilities.TRANSPORT_BLUETOOTH));
            s.append(",transport_vpn=").append(flag(c, NetworkCapabilities.TRANSPORT_VPN));
            s.append(",cap_internet=").append(capabilityFlag(c, NetworkCapabilities.NET_CAPABILITY_INTERNET));
            s.append(",cap_not_metered=").append(capabilityFlag(c, NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
            s.append(",cap_not_restricted=").append(capabilityFlag(c, NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED));
            s.append(",cap_trusted=").append(capabilityFlag(c, NetworkCapabilities.NET_CAPABILITY_TRUSTED));
            s.append(",cap_not_vpn=").append(capabilityFlag(c, NetworkCapabilities.NET_CAPABILITY_NOT_VPN));
            if (Build.VERSION.SDK_INT >= 23) {
                s.append(",cap_validated=").append(capabilityFlag(c, NetworkCapabilities.NET_CAPABILITY_VALIDATED));
            }
            return s.toString();
        }

        private static int flag(NetworkCapabilities c, int transport) {
            return c.hasTransport(transport) ? 1 : 0;
        }

        private static int capabilityFlag(NetworkCapabilities c, int capability) {
            return c.hasCapability(capability) ? 1 : 0;
        }
    }

    @TargetApi(26)
    private static final class Api26 {
        static int index(String name) { return android.system.Os.if_nametoindex(name); }
    }

    private FrameworkChecks() { }
}

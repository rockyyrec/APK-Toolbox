package io.github.bl3xand.apkcloner.spoof;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/** Native replacement for the Lustx/Morphe SpoofWifiPatch extension. */
@SuppressWarnings("deprecation")
public final class SpoofWifiPatch {
    private SpoofWifiPatch() {}

    // ---- Context.getSystemService (pass-through) ----
    public static Object getSystemService(Context ctx, String name) { return ctx.getSystemService(name); }
    public static Object getSystemService(Context ctx, Class<?> clazz) { return ctx.getSystemService(clazz); }

    // ---- ConnectivityManager / NetworkInfo ----
    public static NetworkInfo getActiveNetworkInfo(ConnectivityManager cm) { return cm.getActiveNetworkInfo(); }
    public static NetworkInfo getActiveNetworkInfoOffline(ConnectivityManager cm) { return null; }

    public static boolean isConnected(NetworkInfo info) { return info != null && info.isConnected(); }
    public static boolean isConnectedOffline(NetworkInfo info) { return false; }
    public static boolean isConnectedOrConnecting(NetworkInfo info) { return info != null && info.isConnectedOrConnecting(); }
    public static boolean isConnectedOrConnectingOffline(NetworkInfo info) { return false; }
    public static boolean isAvailable(NetworkInfo info) { return info != null && info.isAvailable(); }
    public static boolean isAvailableOffline(NetworkInfo info) { return false; }
    public static NetworkInfo.State getState(NetworkInfo info) { return info == null ? null : info.getState(); }
    public static NetworkInfo.State getStateOffline(NetworkInfo info) { return NetworkInfo.State.DISCONNECTED; }
    public static NetworkInfo.DetailedState getDetailedState(NetworkInfo info) { return info == null ? null : info.getDetailedState(); }
    public static NetworkInfo.DetailedState getDetailedStateOffline(NetworkInfo info) { return NetworkInfo.DetailedState.DISCONNECTED; }

    public static boolean isActiveNetworkMetered(ConnectivityManager cm) { return cm.isActiveNetworkMetered(); }
    public static boolean isActiveNetworkMeteredOffline(ConnectivityManager cm) { return false; }
    public static Network getActiveNetwork(ConnectivityManager cm) { return cm.getActiveNetwork(); }
    public static Network getActiveNetworkOffline(ConnectivityManager cm) { return null; }
    public static NetworkInfo getNetworkInfo(ConnectivityManager cm, Network network) { return cm.getNetworkInfo(network); }
    public static NetworkInfo getNetworkInfoOffline(ConnectivityManager cm, Network network) { return null; }

    public static boolean hasTransport(NetworkCapabilities caps, int transport) { return caps != null && caps.hasTransport(transport); }
    public static boolean hasTransportOffline(NetworkCapabilities caps, int transport) { return false; }
    public static boolean hasCapability(NetworkCapabilities caps, int capability) { return caps != null && caps.hasCapability(capability); }
    public static boolean hasCapabilityOffline(NetworkCapabilities caps, int capability) { return false; }

    public static void registerBestMatchingNetworkCallback(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback, android.os.Handler handler) {
        cm.registerBestMatchingNetworkCallback(request, callback, handler);
    }
    public static void registerDefaultNetworkCallback(ConnectivityManager cm, ConnectivityManager.NetworkCallback callback) {
        cm.registerDefaultNetworkCallback(callback);
    }
    public static void registerDefaultNetworkCallback(ConnectivityManager cm, ConnectivityManager.NetworkCallback callback, android.os.Handler handler) {
        cm.registerDefaultNetworkCallback(callback, handler);
    }
    public static void registerNetworkCallback(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback) {
        cm.registerNetworkCallback(request, callback);
    }
    public static void registerNetworkCallback(ConnectivityManager cm, android.net.NetworkRequest request, android.app.PendingIntent intent) {
        cm.registerNetworkCallback(request, intent);
    }
    public static void registerNetworkCallback(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback, android.os.Handler handler) {
        cm.registerNetworkCallback(request, callback, handler);
    }
    public static void requestNetwork(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback) {
        cm.requestNetwork(request, callback);
    }
    public static void requestNetwork(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback, int timeoutMs) {
        cm.requestNetwork(request, callback, timeoutMs);
    }
    public static void requestNetwork(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback, android.os.Handler handler) {
        cm.requestNetwork(request, callback, handler);
    }
    public static void requestNetwork(ConnectivityManager cm, android.net.NetworkRequest request, android.app.PendingIntent intent) {
        cm.requestNetwork(request, intent);
    }
    public static void requestNetwork(ConnectivityManager cm, android.net.NetworkRequest request, ConnectivityManager.NetworkCallback callback, android.os.Handler handler, int timeoutMs) {
        cm.requestNetwork(request, callback, handler, timeoutMs);
    }
    public static void unregisterNetworkCallback(ConnectivityManager cm, ConnectivityManager.NetworkCallback callback) {
        cm.unregisterNetworkCallback(callback);
    }
    public static void unregisterNetworkCallback(ConnectivityManager cm, android.app.PendingIntent intent) {
        cm.unregisterNetworkCallback(intent);
    }

    // ---- WifiManager ----
    public static List<android.net.wifi.ScanResult> getScanResults(WifiManager wm) { return wm.getScanResults(); }
    public static List<android.net.wifi.ScanResult> getScanResultsOffline(WifiManager wm) { return Collections.emptyList(); }
    public static WifiInfo getConnectionInfo(WifiManager wm) { return wm.getConnectionInfo(); }
    public static WifiInfo getConnectionInfoOffline(WifiManager wm) { return null; }
    public static DhcpInfo getDhcpInfo(WifiManager wm) { return wm.getDhcpInfo(); }
    public static DhcpInfo getDhcpInfoOffline(WifiManager wm) { return null; }
    public static boolean isWifiEnabled(WifiManager wm) { return true; }
    public static boolean isWifiEnabledOffline(WifiManager wm) { return false; }
    public static int getWifiState(WifiManager wm) { return WifiManager.WIFI_STATE_ENABLED; }
    public static int getWifiStateOffline(WifiManager wm) { return WifiManager.WIFI_STATE_DISABLED; }
    public static boolean startScan(WifiManager wm) { return wm.startScan(); }
    public static boolean startScanOffline(WifiManager wm) { return false; }
    public static List<WifiConfiguration> getConfiguredNetworks(WifiManager wm) { return wm.getConfiguredNetworks(); }
    public static List<WifiConfiguration> getConfiguredNetworksOffline(WifiManager wm) { return Collections.emptyList(); }

    // ---- Connectivity enumeration ----
    public static LinkProperties getLinkProperties(ConnectivityManager cm, Network network) { return cm.getLinkProperties(network); }
    public static LinkProperties getLinkPropertiesOffline(ConnectivityManager cm, Network network) { return null; }
    public static Network[] getAllNetworks(ConnectivityManager cm) { return cm.getAllNetworks(); }
    public static Network[] getAllNetworksOffline(ConnectivityManager cm) { return new Network[0]; }
    public static NetworkInfo[] getAllNetworkInfo(ConnectivityManager cm) { return cm.getAllNetworkInfo(); }
    public static NetworkInfo[] getAllNetworkInfoOffline(ConnectivityManager cm) { return new NetworkInfo[0]; }
    public static NetworkCapabilities getNetworkCapabilities(ConnectivityManager cm, Network network) { return cm.getNetworkCapabilities(network); }
    public static NetworkCapabilities getNetworkCapabilitiesOffline(ConnectivityManager cm, Network network) { return null; }

    // ---- java.net.NetworkInterface (static) ----
    private static NetworkInterface loopback() {
        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            if (all != null) {
                while (all.hasMoreElements()) {
                    NetworkInterface n = all.nextElement();
                    if (n != null && n.isLoopback()) return n;
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    public static Enumeration<NetworkInterface> getNetworkInterfaces() {
        try { return NetworkInterface.getNetworkInterfaces(); } catch (Throwable t) { return Collections.emptyEnumeration(); }
    }
    public static Enumeration<NetworkInterface> getNetworkInterfacesOffline() {
        List<NetworkInterface> list = new ArrayList<>();
        NetworkInterface lo = loopback();
        if (lo != null) list.add(lo);
        return Collections.enumeration(list);
    }
    public static NetworkInterface getByName(String name) {
        try { return NetworkInterface.getByName(name); } catch (Throwable t) { return null; }
    }
    public static NetworkInterface getByNameOffline(String name) {
        try {
            if ("lo".equals(name) || "lo0".equals(name)) return NetworkInterface.getByName(name);
        } catch (Throwable ignored) {}
        return null;
    }
    public static NetworkInterface getByInetAddress(InetAddress address) {
        try { return NetworkInterface.getByInetAddress(address); } catch (Throwable t) { return null; }
    }
    public static NetworkInterface getByInetAddressOffline(InetAddress address) {
        try {
            if (address != null && address.isLoopbackAddress()) return NetworkInterface.getByInetAddress(address);
        } catch (Throwable ignored) {}
        return null;
    }
    public static NetworkInterface getByIndex(int index) {
        try { return NetworkInterface.getByIndex(index); } catch (Throwable t) { return null; }
    }
    public static NetworkInterface getByIndexOffline(int index) {
        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            if (all != null) {
                while (all.hasMoreElements()) {
                    NetworkInterface n = all.nextElement();
                    if (n != null && n.isLoopback()) return n;
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    // ---- InetAddress ----
    public static InetAddress resolveHost(String host) throws IOException { return InetAddress.getByName(host); }
    public static InetAddress resolveHostOffline(String host) { return InetAddress.getLoopbackAddress(); }
    public static InetAddress[] resolveAllHosts(String host) throws IOException { return InetAddress.getAllByName(host); }
    public static InetAddress[] resolveAllHostsOffline(String host) { return new InetAddress[]{InetAddress.getLoopbackAddress()}; }

    // ---- Sockets ----
    public static void socketConnect(Socket socket, SocketAddress address) throws IOException { socket.connect(address); }
    public static void socketConnect(Socket socket, SocketAddress address, int timeout) throws IOException { socket.connect(address, timeout); }
    public static void socketConnectOffline(Socket socket, SocketAddress address) throws IOException { throw new IOException("Offline (patched)"); }
    public static void socketConnectOffline(Socket socket, SocketAddress address, int timeout) throws IOException { throw new IOException("Offline (patched)"); }
    public static void datagramConnect(DatagramSocket socket, InetAddress address, int port) throws IOException { socket.connect(address, port); }
    public static void datagramConnectOffline(DatagramSocket socket, InetAddress address, int port) throws IOException { throw new IOException("Offline (patched)"); }
    public static void datagramConnect(DatagramSocket socket, SocketAddress address) throws IOException { socket.connect(address); }
    public static void datagramConnectOffline(DatagramSocket socket, SocketAddress address) throws IOException { throw new IOException("Offline (patched)"); }
    public static void datagramSend(DatagramSocket socket, DatagramPacket packet) throws IOException { socket.send(packet); }
    public static void datagramSendOffline(DatagramSocket socket, DatagramPacket packet) throws IOException { throw new IOException("Offline (patched)"); }
}

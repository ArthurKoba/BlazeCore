package com.blazecore.ipprobe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Base64;
import android.util.Log;
import com.blazecore.BlazeCoreNative;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

public final class ProbeService extends VpnService {
    private static final String TAG = "BlazeCoreIpProbe";
    static final String ACTION_START = "com.blazecore.ipprobe.START";
    static final String ACTION_STOP = "com.blazecore.ipprobe.STOP";
    private static final AtomicReference<String> LAST_STARTED_CONFIG = new AtomicReference<>();
    private final AtomicInteger protects = new AtomicInteger();
    private final List<DatagramSocket> sockets = new ArrayList<>();
    private final ExecutorService lifecycle = Executors.newSingleThreadExecutor();
    private volatile long handle;
    private ParcelFileDescriptor tunnel;
    public static final class Protector {
        private final ProbeService service;
        public Protector(ProbeService service) { this.service = service; }
        public boolean protect(int fd) {
            boolean result = service.protect(fd);
            if (result) service.protects.incrementAndGet();
            Log.i(TAG, "PROTECT " + result); return result;
        }
    }
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            Log.i(TAG, "STOP_REQUEST");
            lifecycle.execute(new Runnable() {
                @Override public void run() {
                    closeProbe();
                    stopSelfResult(id);
                }
            });
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) return START_NOT_STICKY;
        String encoded = intent.getStringExtra("config");
        if (encoded == null || encoded.isEmpty()) return START_NOT_STICKY;
        NotificationManager notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel("ipprobe", "IP probe", NotificationManager.IMPORTANCE_LOW));
        startForeground(23, new Notification.Builder(this, "ipprobe").setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Isolated IP qualification").build());
        lifecycle.execute(new Runnable() {
            @Override public void run() { startProbe(encoded); }
        });
        return START_NOT_STICKY;
    }
    private void startProbe(String encoded) {
        if (handle > 0 || encoded.equals(LAST_STARTED_CONFIG.getAndSet(encoded))) {
            Log.i(TAG, "DUPLICATE_START");
            return;
        }
        try {
            JSONObject settings = new JSONObject(new String(Base64.decode(encoded, Base64.DEFAULT), StandardCharsets.UTF_8));
            ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
            List<Network> previousNetworks = Arrays.asList(connectivity.getAllNetworks());
            tunnel = new Builder().setSession("BlazeCore IP qualification").setMtu(1408).setBlocking(false)
                .addAddress("10.77.0.2", 32).addAddress("fd77::2", 128).addRoute("0.0.0.0", 0).addRoute("::", 0).establish();
            if (tunnel == null) throw new IllegalStateException("VPN establish returned null");
            BlazeCoreNative.init("debug");
            long started = BlazeCoreNative.startWithFd(settings.getString("yaml"), tunnel.getFd(), new Protector(this));
            if (started <= 0) throw new IllegalStateException("JNI startup rejected configuration");
            handle = started;
            Log.i(TAG, "STARTED " + BlazeCoreNative.getVersion() + " handle=" + handle);
            Network network = awaitProbeNetwork(connectivity, previousNetworks);
            listener(network, "10.77.0.2", "reverse-UDP4");
            listener(network, "fd77::2", "reverse-UDP6");
            Thread.sleep(3000);
            exchange(network, "10.77.0.2", "10.77.0.1", "android-IP-UDP4");
            exchange(network, "fd77::2", "fd77::1", "android-IP-UDP6");
            if (!BlazeCoreNative.notifyNetworkChanged(handle)) {
                throw new IllegalStateException("JNI rejected the active VPN session's network change");
            }
            exchange(network, "10.77.0.2", "10.77.0.1", "android-IP-UDP4-after-network-event");
            try (DatagramSocket control = new DatagramSocket()) {
                network.bindSocket(control);
                byte[] marker = "android-IP-unprotected-control".getBytes(StandardCharsets.UTF_8);
                control.send(new DatagramPacket(marker, marker.length, InetAddress.getByName("10.0.2.2"), settings.getInt("guard_port")));
            }
            Log.i(TAG, "READY running=" + BlazeCoreNative.isRunning() + " protect=" + protects.get());
        } catch (Exception error) {
            Log.e(TAG, "FAILED", error);
            closeProbe();
            stopSelf();
        }
    }
    private void exchange(Network network, String local, String remote, String marker) throws Exception {
        try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(InetAddress.getByName(local), 0))) {
            network.bindSocket(socket);
            socket.setSoTimeout(2500);
            byte[] data = marker.getBytes(StandardCharsets.UTF_8);
            DatagramPacket request = new DatagramPacket(data, data.length, InetAddress.getByName(remote), 7000);
            byte[] bytes = new byte[2048];
            DatagramPacket reply = new DatagramPacket(bytes, bytes.length);
            for (int attempt = 0; attempt < 4; attempt++) {
                socket.send(request);
                try {
                    socket.receive(reply);
                } catch (java.net.SocketTimeoutException timeout) {
                    if (attempt == 3) throw timeout;
                    continue;
                }
                if (!Arrays.equals(data, Arrays.copyOf(bytes, reply.getLength()))) {
                    throw new IllegalStateException("UDP content changed");
                }
                Log.i(TAG, marker + "_OK");
                return;
            }
        }
    }
    private void listener(Network network, String address, String marker) throws Exception {
        DatagramSocket socket = new DatagramSocket(new InetSocketAddress(InetAddress.getByName(address), 7001));
        network.bindSocket(socket);
        socket.setSoTimeout(60000); synchronized (sockets) { sockets.add(socket); }
        new Thread(new Runnable() { @Override public void run() {
            try {
                byte[] bytes = new byte[2048]; DatagramPacket packet = new DatagramPacket(bytes, bytes.length); socket.receive(packet);
                String actual = new String(packet.getData(), 0, packet.getLength(), StandardCharsets.UTF_8);
                if (!actual.equals(marker)) throw new IllegalStateException("unsolicited UDP content changed");
                socket.send(new DatagramPacket(packet.getData(), packet.getLength(), packet.getAddress(), packet.getPort()));
                Log.i(TAG, marker + "_OK");
            } catch (Exception error) { if (!socket.isClosed()) Log.e(TAG, "FAILED reverse UDP", error); }
        } }, "ip-probe-reverse").start();
    }
    private Network awaitProbeNetwork(ConnectivityManager manager, List<Network> previous)
            throws java.io.IOException, InterruptedException {
        long deadline = SystemClock.elapsedRealtime() + 10000;
        java.net.SocketException lastBindError = null;
        while (SystemClock.elapsedRealtime() < deadline) {
            for (Network network : manager.getAllNetworks()) {
                if (previous.contains(network)) continue;
                NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
                if (capabilities == null || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                try (DatagramSocket probe = new DatagramSocket()) {
                    network.bindSocket(probe);
                    Log.i(TAG, "PROBE_VPN_AVAILABLE network=" + network);
                    return network;
                } catch (java.net.SocketException pending) {
                    lastBindError = pending;
                }
            }
            Thread.sleep(100);
        }
        throw new java.io.IOException("Android did not publish a bindable replacement VPN network", lastBindError);
    }
    private void closeProbe() {
        synchronized (sockets) {
            for (DatagramSocket socket : sockets) socket.close();
            sockets.clear();
        }
        long stopping = handle;
        handle = 0;
        if (stopping > 0) BlazeCoreNative.stop(stopping);
        if (tunnel != null) {
            try { tunnel.close(); } catch (Exception ignored) {}
            tunnel = null;
        }
        if (stopping > 0) {
            Log.i(TAG, "STOPPED running=" + BlazeCoreNative.isRunning() + " protect=" + protects.get());
        }
    }
    @Override public void onDestroy() {
        lifecycle.execute(new Runnable() {
            @Override public void run() { closeProbe(); }
        });
        lifecycle.shutdown();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }
}

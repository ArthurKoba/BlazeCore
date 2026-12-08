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
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONObject;

public final class ProbeService extends VpnService {
    private static final String TAG = "BlazeCoreIpProbe";
    private final AtomicInteger protects = new AtomicInteger();
    private final List<DatagramSocket> sockets = new ArrayList<>();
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
        NotificationManager notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel("ipprobe", "IP probe", NotificationManager.IMPORTANCE_LOW));
        startForeground(23, new Notification.Builder(this, "ipprobe").setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Isolated IP qualification").build());
        String encoded = intent.getStringExtra("config");
        new Thread(new Runnable() { @Override public void run() { startProbe(encoded); } }, "ip-probe-start").start();
        return START_NOT_STICKY;
    }
    private void startProbe(String encoded) {
        try {
            JSONObject settings = new JSONObject(new String(Base64.decode(encoded, Base64.DEFAULT), StandardCharsets.UTF_8));
            tunnel = new Builder().setSession("BlazeCore IP qualification").setMtu(1408).setBlocking(false)
                .addAddress("10.77.0.2", 32).addAddress("fd77::2", 128).addRoute("0.0.0.0", 0).addRoute("::", 0).establish();
            if (tunnel == null) throw new IllegalStateException("VPN establish returned null");
            BlazeCoreNative.init("debug");
            handle = BlazeCoreNative.startWithFd(settings.getString("yaml"), tunnel.getFd(), new Protector(this));
            if (handle <= 0) throw new IllegalStateException("JNI startup rejected configuration");
            Log.i(TAG, "STARTED " + BlazeCoreNative.getVersion() + " handle=" + handle);
            listener("10.77.0.2", "reverse-UDP4"); listener("fd77::2", "reverse-UDP6");
            Thread.sleep(3000);
            exchange("10.77.0.2", "10.77.0.1", "android-IP-UDP4");
            exchange("fd77::2", "fd77::1", "android-IP-UDP6");
            try (DatagramSocket control = new DatagramSocket()) {
                bindProbe(control);
                byte[] marker = "android-IP-unprotected-control".getBytes(StandardCharsets.UTF_8);
                control.send(new DatagramPacket(marker, marker.length, InetAddress.getByName("10.0.2.2"), settings.getInt("guard_port")));
            }
            Log.i(TAG, "READY running=" + BlazeCoreNative.isRunning(handle) + " protect=" + protects.get());
        } catch (Exception error) { Log.e(TAG, "FAILED", error); stopSelf(); }
    }
    private void exchange(String local, String remote, String marker) throws Exception {
        try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(InetAddress.getByName(local), 0))) {
            bindProbe(socket);
            socket.setSoTimeout(10000);
            byte[] data = marker.getBytes(StandardCharsets.UTF_8);
            socket.send(new DatagramPacket(data, data.length, InetAddress.getByName(remote), 7000));
            byte[] bytes = new byte[2048]; DatagramPacket packet = new DatagramPacket(bytes, bytes.length); socket.receive(packet);
            if (!Arrays.equals(data, Arrays.copyOf(bytes, packet.getLength()))) throw new IllegalStateException("UDP content changed");
            Log.i(TAG, marker + "_OK");
        }
    }
    private void listener(String address, String marker) throws Exception {
        DatagramSocket socket = new DatagramSocket(new InetSocketAddress(InetAddress.getByName(address), 7001));
        bindProbe(socket);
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
    private void bindProbe(DatagramSocket socket) throws java.io.IOException {
        ConnectivityManager manager = (ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
        for (Network network : manager.getAllNetworks()) {
            NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
            if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                network.bindSocket(socket);
                Log.i(TAG, "PROBE_VPN_BOUND");
                return;
            }
        }
        throw new java.io.IOException("test VPN network is not published");
    }
    @Override public void onDestroy() {
        synchronized (sockets) { for (DatagramSocket socket : sockets) socket.close(); }
        long stopping = handle; handle = 0;
        if (stopping > 0) { BlazeCoreNative.stop(stopping); Log.i(TAG, "STOPPED running=" + BlazeCoreNative.isRunning(stopping) + " protect=" + protects.get()); }
        if (tunnel != null) { try { tunnel.close(); } catch (Exception ignored) {} }
        stopForeground(STOP_FOREGROUND_REMOVE); super.onDestroy();
    }
}

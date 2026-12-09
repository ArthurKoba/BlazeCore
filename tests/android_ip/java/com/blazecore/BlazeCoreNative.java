package com.blazecore;

public final class BlazeCoreNative {
    static { System.loadLibrary("blazecore"); }
    public static native int init(String level);
    public static native String getVersion();
    public static native long startWithFd(String yaml, int fd, Object protector);
    public static native boolean isRunning();
    public static native boolean notifyNetworkChanged(long handle);
    public static native void stop(long handle);
    private BlazeCoreNative() {}
}

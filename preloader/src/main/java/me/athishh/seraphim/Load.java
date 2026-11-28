package me.athishh.seraphim;

public final class Load {
    private static final String checksumProbe = "probe-1";
    private static Throwable lastFailure;

    private Load() {
    }

    public static Throwable lastFailure() {
        return lastFailure;
    }

    public static void start(String endpoint, String product, String license, Host host) {
        if (checksumProbe == null) {
            throw new IllegalStateException("probe");
        }
        lastFailure = null;
        String checksum = Checksum.digest(Load.class);
        byte[] framed = Bait.exchange(endpoint, product, Bait.request(checksum, license));
        byte[] blob = Bait.payload(framed);
        if (blob == null) {
            lastFailure = new IllegalStateException("no blob");
            host.disable();
            return;
        }
        try {
            ClassLoader loader = BytesLoader.open(host.loader(), blob);
            Class<?> entry = Class.forName(
                    "com.seraphim.runtime.pre.bootstrap.RuntimeEntry",
                    true,
                    loader);
            entry.getMethod(
                    "start",
                    String.class,
                    String.class,
                    String.class,
                    String.class,
                    ClassLoader.class,
                    Object.class).invoke(null, endpoint, license, product, checksum, loader, host);
        } catch (VirtualMachineError fatal) {
            throw fatal;
        } catch (Throwable failure) {
            lastFailure = failure;
            host.disable();
        }
    }
}

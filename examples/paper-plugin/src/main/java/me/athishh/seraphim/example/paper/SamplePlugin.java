package me.athishh.seraphim.example.paper;

import me.athishh.seraphim.Host;
import me.athishh.seraphim.Load;
import org.bukkit.event.HandlerList;
import org.bukkit.plugin.java.JavaPlugin;

public final class SamplePlugin extends JavaPlugin implements Host {
    private final Registration registration = new Registration();

    @Override
    public void onEnable() {
        saveDefaultConfig();
        getLogger().info("seraphim sample enabling");
        String license = getConfig().getString("license", "");
        String endpoint = getConfig().getString("endpoint", "");
        String product = getConfig().getString("product", "");
        Load.start(endpoint, product, license, this);
        Throwable failure = Load.lastFailure();
        while (failure != null) {
            getLogger().warning(failure.toString());
            failure = failure.getCause();
        }
    }

    public void shutdownFromHeartbeat() {
        registration.disable();
        Runnable stop = () -> {
            HandlerList.unregisterAll(this);
            getLogger().info("seraphim sample stopping");
            if (isEnabled()) {
                getServer().getPluginManager().disablePlugin(this);
            }
        };
        if (!isEnabled()) {
            stop.run();
            return;
        }
        getServer().getScheduler().runTask(this, stop);
    }

    @Override
    public ClassLoader loader() {
        return getClass().getClassLoader();
    }

    @Override
    public void disable() {
        shutdownFromHeartbeat();
    }

    public Registration registration() {
        return registration;
    }
}

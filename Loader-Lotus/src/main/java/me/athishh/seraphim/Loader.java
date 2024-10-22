package me.athishh.seraphim;

import com.github.Anon8281.universalScheduler.UniversalScheduler;
import com.github.Anon8281.universalScheduler.scheduling.schedulers.TaskScheduler;
import com.github.retrooper.packetevents.PacketEvents;
import io.github.retrooper.packetevents.factory.spigot.SpigotPacketEventsBuilder;
import lombok.Getter;
import lombok.Setter;
import me.athishh.lotus.api.command.CommandHandler;
import me.athishh.lotus.core.util.CC;
import me.athishh.seraphim.mechanism.Load;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * This plugin will load and injected the targeted plugin.
 */
public final class Loader extends JavaPlugin {

    private static Loader INSTANCE;
    private ClassLoader classLoader;
    @Getter@Setter
    private static InjectMeDaddy injectedPlugin;

    @Getter
    private static TaskScheduler scheduler;


    @Override
    public void onLoad() {
        PacketEvents.setAPI(SpigotPacketEventsBuilder.build(this));
        //Are all listeners read only?
        PacketEvents.getAPI().getSettings().reEncodeByDefault(false)
                .checkForUpdates(false)
                .bStats(false);
        PacketEvents.getAPI().load();
    }
    @Override
    public void onEnable() {
        INSTANCE = this;
        /*
         * lmao just add this on client side aswell to act as a "honeypot"
         * that tempts the attacker to modify the loader bytecode on
         * which we will get their ip , location & system details &
         * then load the punisher.
         *
         * These checks are done by the server later so removing them or adding
         * them does nothing :skull:
         */
        if (java.lang.management.ManagementFactory.getRuntimeMXBean().
                getInputArguments().toString().indexOf("-agentlib:jdwp") > 0) {
            log("Something went wrong! Couldn't Connect to Server? Shutting down...");
            setEnabled(false);
            return;
        }

        String vendor = System.getProperty("java.vm.vendor");
        if (vendor.contains("Oracle") || vendor.contains("Sun")) {
            log("Something went wrong! Couldn't Connect to Server? Shutting down...");
            setEnabled(false);
            return;
        }

        final long start = System.currentTimeMillis();

        try {
            Load logic = new Load();
            logic.execute();
        } catch (final Exception exception) {
            exception.printStackTrace(System.err);
            log("&cAttempted to load but failed, shutting down...");
            setEnabled(false);
            return;
        }
        log("&aLotus has been loaded successfully, process took " + (System.currentTimeMillis() - start) + "ms.");
        scheduler = UniversalScheduler.getScheduler(this);
        CommandHandler.setPlugin(this);
        injectedPlugin.onEnable();
    }

    @Override
    public void onDisable() {
        // If any of the class Seraphim or injected plugin is null, it means it wasn't loaded properly.
        if (classLoader == null || injectedPlugin == null) return;
        // Process injected plugin disabling.
        injectedPlugin.onDisable();
        // Kill the class Seraphim (It will be just garbage collected).
        classLoader = null;
        // Unload the instance to be garbage collected.
        INSTANCE = null;
    }

    public static Loader getInstance() {
        return INSTANCE;
    }

    public static void log(String message) {
        Bukkit.getConsoleSender().sendMessage(CC.translate("&7[&4Seraphim&7] &c" + message));
    }

}

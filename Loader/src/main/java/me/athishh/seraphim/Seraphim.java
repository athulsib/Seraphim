package me.athishh.seraphim;

import lombok.Getter;
import lombok.Setter;
import me.athishh.seraphim.mechanism.Load;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.Arrays;
import java.util.List;

/**
 * This plugin will load and injected the targeted plugin.
 */
public final class Seraphim extends JavaPlugin {


    @Getter @Setter
    private static List<InjectMeDaddy> injectedPlugins;


    @Override
    public void onEnable() {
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


        List<String> productNames = Arrays.asList("lotus");
        for (String productName : productNames) {
            try {
                final long start = System.currentTimeMillis();
                Load load = new Load(productName);
                load.execute();
                log("&a" + productName + " has been loaded successfully, process took " + (System.currentTimeMillis() - start) + "ms.");
            } catch (Exception e) {
                log("Failed to load " + productName + "! " + e.getMessage());
            }
        }
    }

    @Override
    public void onDisable() {
        // If any of the class Seraphim or injected plugin is null, it means it wasn't loaded properly.
        if (injectedPlugins.isEmpty()) return;

        // Disable all the injected plugins.
        for (InjectMeDaddy injectMeDaddy : injectedPlugins) {
            injectMeDaddy.onDisable();
        }

        // Unload the instance to be garbage collected.
    }


    public static void log(String message) {
        Bukkit.getConsoleSender().sendMessage("&e[&fSeraphim&e] &f" + message);
    }

}

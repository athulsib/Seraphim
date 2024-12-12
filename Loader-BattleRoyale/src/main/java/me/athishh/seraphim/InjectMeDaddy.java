package me.athishh.seraphim;

/**
 * This interface will be inherited by the injected plugin as a main class to identify it.
 */
public interface InjectMeDaddy {

    void onLoad();
    /**
     * This method will be fired during enabling phase of the Seraphim.
     */
    void onEnable();

    /**
     * This method will be fired during disabling phase of the Seraphim.
     */
    void onDisable();

}

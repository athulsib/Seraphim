/**
 * @Author Athishh
 * @Package me.athishh.lotus.core.utils
 * @Created 12/16/2023
 */

package me.athishh.lotus.core.util;

import me.athishh.lotus.api.gui.buttons.SGButton;
import me.athishh.lotus.api.gui.item.ItemBuilder;
import me.athishh.lotus.api.gui.menu.SGMenu;
import org.bukkit.Material;
import org.bukkit.inventory.ItemStack;

import java.util.Arrays;
import java.util.stream.IntStream;

public class GuiUtil {

    public static SGButton placeholder = new SGButton(new ItemBuilder(Material.BLACK_STAINED_GLASS_PANE).build());
    static ItemStack placeholderItem = new ItemBuilder(Material.BLACK_STAINED_GLASS_PANE).name(" ").build();
    static SGButton defaultButton = new SGButton(placeholderItem);


    public static int[] TILES_1 = {
            0,  1,  2,  3,  4,  5,  6,  7,  8,
            9,                             17,
            18, 19, 20, 21, 22, 23, 24, 25, 26
    };
    public static int[] TILES_PGN1 = {
            0,  1,  2,  3,  4,  5,  6,  7,  8,
            9,                              17,
            18,                             26,
            27,                             35,
            36,                             44,
            45, 46, 47, 48,         51, 52, 53
    };
    public static int[] TILES_PGN2 = {
            0,  1,  2,  3,  4,  5,  6,  7,  8,
            9,                              17,
            18,                             26,
            27,                             35,
            36,                             44,
            45, 46, 47,        52,  51, 52, 53
    };


    /*
     * Fully fill empty slts with placeholder item
     * */
    public static void fillPlaceholder(SGMenu Menu) {
        for (int i = 0; i < Menu.getPageSize(); i++) {
            Menu.setButton(i, defaultButton);
        }
    }

    public SGMenu filledMenu(SGMenu menu) {
        fillPlaceholder(menu);
        return menu;
    }

    /*
     * Fill slots with placeholder item according to Tile Pattern
     * */
    public static void  fillPlaceholder(SGMenu menu, int[] mode) {
        if (Arrays.equals(mode, TILES_1)) {
            IntStream.range(0, TILES_1.length).map(i -> TILES_1.length - i + -1).forEach(
                    index -> menu.setButton(TILES_1[index], placeholder)
            );
        } else if (Arrays.equals(mode, TILES_PGN1)) {
            IntStream.range(0, TILES_PGN1.length).map(i -> TILES_PGN1.length - i + -1).forEach(
                    index -> menu.setButton(TILES_PGN1[index], placeholder)
            );
        }
    }
}

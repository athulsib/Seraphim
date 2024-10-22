package me.athishh.lotus.api.command.paramter;

import lombok.Getter;
import lombok.SneakyThrows;
import org.bukkit.command.CommandSender;

import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.List;

@Getter
public abstract class Processor<T> {

    private final Class<?> type;

    @SneakyThrows
    public Processor() {
        //System.out.println("Debug 1: Entering Processor constructor");
        Type type = ((ParameterizedType) this.getClass().getGenericSuperclass()).getActualTypeArguments()[0];
        this.type = Class.forName(type.getTypeName());
       // System.out.println("Debug 2: Creating processor");
        ParamProcessor.createProcessor(this);
    }

    @SneakyThrows
    public Processor(Class<?> type) {
       // System.out.println("Debug 1: Entering Processor constructor");
        this.type = type;
        //System.out.println("Debug 2: Creating processor");
        ParamProcessor.createProcessor(this);
    }

    /**
     * Process the object
     */
    public abstract T process(CommandSender sender, String supplied);

    /**
     * Processes the tab completion
     */
    public List<String> tabComplete(CommandSender sender, String supplied) {
        //System.out.println("Debug 3: Entering tabComplete method");
        return new ArrayList<>();
    }

}
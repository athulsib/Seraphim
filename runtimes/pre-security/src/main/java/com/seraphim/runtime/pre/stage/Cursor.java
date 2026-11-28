package com.seraphim.runtime.pre.stage;

import com.seraphim.runtime.pre.loader.IsolatedLoader;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

public final class Cursor {
    public Object invoke(IsolatedLoader loader, String className, byte[] bytecode) throws Exception {
        Class<?> type = loader.define(className, bytecode);
        if (nativeEntry(type)) {
            return type;
        }
        Object instance = type.getDeclaredConstructor().newInstance();
        Method run = type.getMethod("run");
        return run.invoke(instance);
    }

    public boolean nativeEntry(Class<?> type) {
        for (Method method : type.getDeclaredMethods()) {
            if (Modifier.isNative(method.getModifiers()) && method.getName().equals("enter")) {
                return true;
            }
        }
        return false;
    }
}

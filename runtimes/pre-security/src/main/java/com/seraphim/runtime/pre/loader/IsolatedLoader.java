package com.seraphim.runtime.pre.loader;

public final class IsolatedLoader extends ClassLoader {
    public IsolatedLoader(ClassLoader parent) {
        super(parent);
    }

    public Class<?> define(String name, byte[] bytes) {
        return defineClass(name, bytes, 0, bytes.length);
    }
}

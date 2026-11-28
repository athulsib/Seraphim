use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JObject, JString, JValueGen};
use jni::sys::{jint, jobject};

use crate::pe;

#[no_mangle]
pub extern "system" fn Java_com_seraphim_runtime_post_NativeEntry_enter<'local>(
    mut env: JNIEnv<'local>,
    class: JClass<'local>,
    token: JByteArray,
    endpoint: JString,
    image: JByteArray,
) -> jint {
    let mut image = match env.convert_byte_array(image) {
        Ok(bytes) => bytes,
        Err(_) => return -1,
    };
    let mut token = match env.convert_byte_array(token) {
        Ok(bytes) => bytes,
        Err(_) => return -1,
    };
    let endpoint = match env.get_string(&endpoint) {
        Ok(text) => text.to_string_lossy().into_owned().into_bytes(),
        Err(_) => return -1,
    };
    let code = if image.len() >= 6 && image.starts_with(b"SRPH") && image[5] & 1 == 1 {
        match product_loader(&mut env, &class) {
            Ok(loader) => {
                let host = pe::Host {
                    env: env.get_raw() as *mut std::ffi::c_void,
                    loader: loader.as_raw() as *mut std::ffi::c_void,
                    define_class,
                    install_jar,
                };
                match pe::call(&image, &token, &endpoint, host) {
                    Ok(value) => value,
                    Err(_) => -1,
                }
            }
            Err(_) => {
                let _ = clear(&mut env);
                -1
            }
        }
    } else {
        match crate::dispatch(&image, &token, &endpoint) {
            Ok(value) => value,
            Err(_) => -1,
        }
    };
    image.fill(0);
    token.fill(0);
    code
}

#[no_mangle]
pub extern "system" fn Java_com_seraphim_runtime_post_NativeEntry_attest<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jni::sys::jbyteArray {
    let Some(bytes) = pe::attest_now() else {
        return std::ptr::null_mut();
    };
    match env.byte_array_from_slice(&bytes) {
        Ok(array) => array.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn product_loader<'a>(env: &mut JNIEnv<'a>, native_class: &JClass<'a>) -> Result<JObject<'a>, jni::errors::Error> {
    let isolated = env
        .call_method(native_class, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let name = env.new_string("com.seraphim.runtime.pre.loader.ProductLoader")?;
    let class_obj = env
        .call_method(
            &isolated,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValueGen::Object(name.as_ref())],
        )?
        .l()?;
    let class = unsafe { JClass::from_raw(class_obj.as_raw()) };
    env.new_object(&class, "(Ljava/lang/ClassLoader;)V", &[JValueGen::Object(&isolated)])
}

unsafe extern "C" fn install_jar(
    env_ptr: *mut std::ffi::c_void,
    loader: *mut std::ffi::c_void,
    bytes: *const u8,
    bytes_len: u64,
) -> i32 {
    if env_ptr.is_null() || loader.is_null() || bytes.is_null() || bytes_len == 0 || bytes_len > 16 * 1024 * 1024 {
        return -1;
    }
    let mut env = match unsafe { JNIEnv::from_raw(env_ptr as *mut jni::sys::JNIEnv) } {
        Ok(env) => env,
        Err(_) => return -1,
    };
    let class_bytes = unsafe { std::slice::from_raw_parts(bytes, bytes_len as usize) };
    let loader = unsafe { JObject::from_raw(loader as jobject) };
    let installed = (|| -> Result<(), jni::errors::Error> {
        let array = env.byte_array_from_slice(class_bytes)?;
        let _entry = env.call_method(
            &loader,
            "install",
            "([B)Ljava/lang/String;",
            &[JValueGen::Object(array.as_ref())],
        )?;
        let zeros = vec![0i8; class_bytes.len()];
        env.set_byte_array_region(&array, 0, &zeros)?;
        Ok(())
    })();
    if clear(&mut env) || installed.is_err() {
        return -1;
    }
    0
}

fn clear(env: &mut JNIEnv) -> bool {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        true
    } else {
        false
    }
}

unsafe extern "C" fn define_class(
    env_ptr: *mut std::ffi::c_void,
    loader: *mut std::ffi::c_void,
    name: *const u8,
    name_len: u64,
    bytes: *const u8,
    bytes_len: u64,
) -> i32 {
    if env_ptr.is_null() || loader.is_null() || name.is_null() || bytes.is_null() {
        return -1;
    }
    if name_len == 0 || name_len > 128 || bytes_len == 0 || bytes_len > 16 * 1024 * 1024 {
        return -1;
    }
    let mut env = match unsafe { JNIEnv::from_raw(env_ptr as *mut jni::sys::JNIEnv) } {
        Ok(env) => env,
        Err(_) => return -1,
    };
    let name_bytes = unsafe { std::slice::from_raw_parts(name, name_len as usize) };
    let class_bytes = unsafe { std::slice::from_raw_parts(bytes, bytes_len as usize) };
    let Ok(name_str) = std::str::from_utf8(name_bytes) else {
        return -1;
    };
    let loader = unsafe { JObject::from_raw(loader as jobject) };
    let defined = (|| -> Result<(), jni::errors::Error> {
        let name = env.new_string(name_str)?;
        let array = env.byte_array_from_slice(class_bytes)?;
        let class = env
            .call_method(
                &loader,
                "define",
                "(Ljava/lang/String;[B)Ljava/lang/Class;",
                &[JValueGen::Object(name.as_ref()), JValueGen::Object(array.as_ref())],
            )?
            .l()?;
        let zeros = vec![0i8; class_bytes.len()];
        env.set_byte_array_region(&array, 0, &zeros)?;
        if class.as_raw().is_null() {
            return Err(jni::errors::Error::NullDeref("class"));
        }
        Ok(())
    })();
    if clear(&mut env) || defined.is_err() {
        return -1;
    }
    0
}

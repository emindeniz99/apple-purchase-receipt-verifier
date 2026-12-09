//! Spike: hand-written JNI over the core. The Java class owns the API; Rust
//! only converts. `unsafe` is confined to the handle round-trip.
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JString};
use jni::strings::JNIString;
use jni::sys::{jlong, jstring};
use jni::{jni_str, Env, EnvUnowned};

fn throw(env: &mut Env, reason: &str, detail: &str) {
    let _ = env.throw_new(jni_str!("spike/jni/VerificationException"), JNIString::from(format!("{reason}: {detail}")));
}

#[no_mangle]
pub extern "system" fn Java_spike_jni_ReceiptVerifier_create(mut env: EnvUnowned, _c: JClass, bundle_id: JString) -> jlong {
    env.with_env_no_catch(|env| -> jni::errors::Result<jlong> {
        let bid: String = match bundle_id.try_to_string(env) { Ok(s) => s, Err(_) => return Ok(0) };
        Ok(match aprv::ReceiptVerifier::builder().bundle_id(bid).trusted_roots(aprv::apple_receipt_roots().to_vec()).build() {
            Ok(v) => Box::into_raw(Box::new(v)) as jlong,
            Err(e) => { throw(env, "CONFIG", e.detail()); 0 }
        })
    }).resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_spike_jni_ReceiptVerifier_verifyBase64(mut env: EnvUnowned, _c: JClass, handle: jlong, b64: JString) -> jstring {
    // SAFETY: handle came from create() and the Java side guards against use after destroy.
    let v = unsafe { &*(handle as *const aprv::ReceiptVerifier) };
    env.with_env_no_catch(|env| -> jni::errors::Result<JString> {
        let s: String = match b64.try_to_string(env) { Ok(s) => s, Err(_) => return Ok(JString::default()) };
        Ok(match v.verify_base64(&s) {
            Ok(r) => env.new_string(r.bundle_id.unwrap_or_default()).unwrap_or_default(),
            Err(e) => { throw(env, e.reason().as_str(), e.detail()); JString::default() }
        })
    }).resolve::<ThrowRuntimeExAndDefault>().into_raw()
}

#[no_mangle]
pub extern "system" fn Java_spike_jni_ReceiptVerifier_destroy(_env: EnvUnowned, _c: JClass, handle: jlong) {
    if handle != 0 {
        // SAFETY: called once by close().
        drop(unsafe { Box::from_raw(handle as *mut aprv::ReceiptVerifier) });
    }
}

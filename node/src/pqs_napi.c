// Node-API addon for pqs-safe: the same Go implementation as libpqs, linked
// statically and called without node:ffi. Build it with `npm run build`
// (scripts/build.mjs), which writes prebuilds/<platform>-<arch>/pqs.node. Load
// it through index.mjs, which checks and converts arguments; the functions
// here take Buffers only:
//
//	encrypt(key, sign, data)   -> Buffer
//	decrypt(key, verify, data) -> { plaintext: Buffer, signed: boolean }
//
// sign and verify may be undefined or null.

#define NAPI_VERSION 8
#include <node_api.h>

#include <stdbool.h>
#include <stddef.h>

#include "libpqs.h"

typedef struct {
	void *data;
	size_t len;
} bytes;

// get_bytes reads a Buffer or Uint8Array argument without copying it. The
// memory is only used during the call. On failure it throws and returns false.
static bool get_bytes(napi_env env, napi_value value, bool optional, const char *message, bytes *out) {
	out->data = NULL;
	out->len = 0;

	napi_valuetype type;
	if (napi_typeof(env, value, &type) != napi_ok) return false;
	if (optional && (type == napi_undefined || type == napi_null)) return true;

	bool is_buffer = false;
	if (napi_is_buffer(env, value, &is_buffer) != napi_ok) return false;
	if (!is_buffer) {
		napi_throw_type_error(env, NULL, message);
		return false;
	}
	return napi_get_buffer_info(env, value, &out->data, &out->len) == napi_ok;
}

static bool get_args(napi_env env, napi_callback_info info, bytes *key, bytes *other, bytes *data) {
	napi_value argv[3];
	size_t argc = 3; // missing arguments are filled in as undefined
	if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return false;
	return get_bytes(env, argv[0], false, "key must be a Buffer", key) &&
		get_bytes(env, argv[1], true, "sign or verify key must be a Buffer", other) &&
		get_bytes(env, argv[2], false, "data must be a Buffer", data);
}

// take_bytes copies a result of the library into a Buffer and releases it.
// It does not let the Buffer take over the memory instead
// (napi_create_external_buffer): Node.js frees such memory only when the
// event loop turns, so a loop of synchronous calls would pile it up.
static napi_value take_bytes(napi_env env, void *data, size_t len) {
	napi_value result;
	napi_status status = napi_create_buffer_copy(env, len, data, NULL, &result);
	pqs_free(data);
	return status == napi_ok ? result : NULL;
}

// throw_message throws an error message of the library and releases it.
static napi_value throw_message(napi_env env, char *message) {
	napi_throw_error(env, NULL, message);
	pqs_free(message);
	return NULL;
}

static napi_value encrypt(napi_env env, napi_callback_info info) {
	bytes key, sign, data;
	if (!get_args(env, info, &key, &sign, &data)) return NULL;

	void *out = NULL;
	size_t out_len = 0;
	char *err = NULL;
	if (pqs_encrypt(key.data, key.len, sign.data, sign.len, data.data, data.len, &out, &out_len, &err) != 0) {
		return throw_message(env, err);
	}
	return take_bytes(env, out, out_len);
}

static napi_value decrypt(napi_env env, napi_callback_info info) {
	bytes key, verify, data;
	if (!get_args(env, info, &key, &verify, &data)) return NULL;

	void *out = NULL;
	size_t out_len = 0;
	int is_signed = 0;
	char *err = NULL;
	if (pqs_decrypt(key.data, key.len, verify.data, verify.len, data.data, data.len, &out, &out_len, &is_signed, &err) != 0) {
		return throw_message(env, err);
	}

	napi_value plaintext = take_bytes(env, out, out_len);
	napi_value signed_value, result;
	if (plaintext == NULL ||
		napi_get_boolean(env, is_signed != 0, &signed_value) != napi_ok ||
		napi_create_object(env, &result) != napi_ok ||
		napi_set_named_property(env, result, "plaintext", plaintext) != napi_ok ||
		napi_set_named_property(env, result, "signed", signed_value) != napi_ok) {
		return NULL;
	}
	return result;
}

NAPI_MODULE_INIT() {
	napi_property_descriptor properties[] = {
		{"encrypt", NULL, encrypt, NULL, NULL, NULL, napi_enumerable, NULL},
		{"decrypt", NULL, decrypt, NULL, NULL, NULL, napi_enumerable, NULL},
	};
	if (napi_define_properties(env, exports, 2, properties) != napi_ok) return NULL;
	return exports;
}

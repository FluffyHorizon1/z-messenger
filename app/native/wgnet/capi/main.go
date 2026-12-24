// C API for the app (dart:ffi). Build:
//
//	go build -buildmode=c-shared -o libwgnet.so ./capi      (Linux)
//	... wgnet.dll / libwgnet.dylib on Windows / macOS
//	Android: see ../build_android.sh (NDK clang per ABI).
//
// Strings in and out are UTF-8, NUL-terminated. Every string returned
// must be released with wg_free.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"sync"
	"unsafe"

	wgnet "zmessenger/wgnet"
)

var (
	mu      sync.Mutex
	next    int64 = 1
	engines       = map[int64]*wgnet.Engine{}
)

func out(v any) *C.char {
	b, _ := json.Marshal(v)
	return C.CString(string(b))
}

// wg_start: config JSON in; {"handle":n,"port":p,"token":"…"} or
// {"error":"bad_config|endpoint|device|proxy"} out.
//
//export wg_start
func wg_start(cfg *C.char) *C.char {
	c, err := wgnet.ParseConfig([]byte(C.GoString(cfg)))
	if err != nil {
		return out(map[string]string{"error": err.Error()})
	}
	e, err := wgnet.Start(c)
	if err != nil {
		return out(map[string]string{"error": err.Error()})
	}
	mu.Lock()
	h := next
	next++
	engines[h] = e
	mu.Unlock()
	return out(map[string]any{"handle": h, "port": e.Port(), "token": e.Token()})
}

func get(h C.longlong) *wgnet.Engine {
	mu.Lock()
	defer mu.Unlock()
	return engines[int64(h)]
}

// wg_last_handshake: epoch ms of the latest handshake, 0 if none, -1 for
// an unknown handle.
//
//export wg_last_handshake
func wg_last_handshake(h C.longlong) C.longlong {
	e := get(h)
	if e == nil {
		return -1
	}
	t := e.LastHandshake()
	if t.IsZero() {
		return 0
	}
	return C.longlong(t.UnixMilli())
}

// wg_stop: 0 on success, -1 for an unknown handle.
//
//export wg_stop
func wg_stop(h C.longlong) C.int {
	mu.Lock()
	e := engines[int64(h)]
	delete(engines, int64(h))
	mu.Unlock()
	if e == nil {
		return -1
	}
	e.Stop()
	return 0
}

//export wg_free
func wg_free(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}

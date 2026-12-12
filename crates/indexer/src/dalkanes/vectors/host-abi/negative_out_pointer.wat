;; Pointers are unsigned 32-bit offsets (spec 0.5.1 §7): -4 is 0xFFFFFFFC, past the end of
;; memory, so alkane_sender returns -1 (0.5.0 builds of dogex clamped it to 0 and wrote there).
(module
  (import "env" "alkane_sender" (func $s (param i32) (result i32)))
  (import "env" "return_data" (func $ret (param i32 i32)))
  (memory (export "memory") 1)
  (func (export "__dalk_execute") (param i32 i32) (result i32)
    (i32.store (i32.const 100) (call $s (i32.const -4)))
    (i32.store (i32.const 104) (call $s (i32.const 0)))
    (call $ret (i32.const 100) (i32.const 8))
    (i32.const 0)))

;; call / staticcall (spec 0.5.1 §7.6): the 10,000 base charge comes before the id, memory and
;; calldata checks and before the target lookup, and stays charged when they fail.
(module
  (import "env" "staticcall" (func $sc (param i64 i64 i32 i32 i32 i32 i64) (result i32)))
  (import "env" "return_data" (func $ret (param i32 i32)))
  (memory (export "memory") 1)
  (func (export "__dalk_execute") (param i32 i32) (result i32)
    ;; A negative block id.
    (i32.store (i32.const 0) (call $sc (i64.const -1) (i64.const 0) (i32.const 0) (i32.const 0)
      (i32.const 16) (i32.const 8) (i64.const 50000)))
    ;; Calldata out of bounds (pointer 0xFFFFFFFF).
    (i32.store (i32.const 4) (call $sc (i64.const 9) (i64.const 1) (i32.const -1) (i32.const 8)
      (i32.const 16) (i32.const 8) (i64.const 50000)))
    ;; No contract at 9:9.
    (i32.store (i32.const 8) (call $sc (i64.const 9) (i64.const 9) (i32.const 0) (i32.const 0)
      (i32.const 16) (i32.const 8) (i64.const 50000)))
    (call $ret (i32.const 0) (i32.const 12))
    (i32.const 0)))

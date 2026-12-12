;; A host import whose charge does not fit traps at once (spec 0.5.1 §6.4, §7): the charge
;; is not taken, fuel_used is what was used before the import, and no return data is kept.
(module
  (import "env" "return_data" (func $ret (param i32 i32)))
  (import "env" "sha256" (func $sha (param i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (data (i32.const 0) "ab")
  (func (export "__dalk_execute") (param i32 i32) (result i32)
    (call $ret (i32.const 0) (i32.const 2))
    ;; 2,000 + 3 x 65,536 = 198,608 fuel, more than the frame has left.
    (drop (call $sha (i32.const 0) (i32.const 65536) (i32.const 100)))
    (i32.const 0)))

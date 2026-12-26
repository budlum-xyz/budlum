use crate::ast::*;
use crate::CompileError;
use bud_isa::{Instruction, IsaProfile, Opcode};

/// Per-variable codegen metadata. Alongside the assigned register we
/// Track the struct type a variable holds (when it holds a struct
/// Pointer). `FieldAccess` uses this to resolve the field offset within
/// The base expression's *actual* struct layout instead of guessing by
/// Scanning every declared struct - which is wrong (and, because
/// `struct_layouts` is a hash map, non-deterministic) as soon as two
/// Structs declare a field with the same name at different positions.
///
/// This mirrors the semantic analyzer, whose environment already maps
/// Each variable to a `Type` (including `Type::Struct(name)`); codegen
/// Is a separate pass and therefore keeps its own minimal type record.
/// Registers holding one `Map` entry, see [`Codegen::emit_map_entry`].
struct MapEntry {
    /// The slot of the value; the four digest lanes follow it.
    value_slot: u8,
    /// The entry's 256-bit digest, one lane per register.
    lanes: [u8; 4],
    /// 1 when the block already belongs to this key, 0 when it is empty.
    owned: u8,
}

#[derive(Clone)]
struct VarInfo {
    reg: u8,
    /// `Some(struct_name)` when this variable holds a pointer to that
    /// Struct; `None` for scalar values (u64 / bool / field) or when
    /// The type cannot be resolved statically.
    struct_type: Option<String>,
}

pub struct Codegen {
    instructions: Vec<u64>,
    next_reg: u8,
    /// Read only by the experimental opcode gate in `emit`.
    #[cfg(feature = "experimental")]
    profile: IsaProfile,
    error: Option<CompileError>,
    unpatched_calls: Vec<(usize, String)>,
    struct_layouts: std::collections::HashMap<String, Vec<String>>,
    /// The declared type of every struct field, by struct and field name:
    /// what lets `b.a.q` resolve `a` to its struct and `q` to that struct's
    /// layout rather than to whichever layout happens to name a `q`.
    struct_field_types:
        std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// The declared return type of every function, so `f().x` resolves.
    function_returns: std::collections::HashMap<String, String>,
    /// Byte offsets under [`crate::WITNESS_BASE`] for declared private witness fields.
    witness_offsets: std::collections::HashMap<String, i32>,
    /// The declared parameter count of every function, so a call with the
    /// wrong number of arguments cannot unbalance the VM stack.
    function_arities: std::collections::HashMap<String, usize>,
}

impl Default for Codegen {
    fn default() -> Self {
        Self::new()
    }
}

impl Codegen {
    pub fn new() -> Self {
        Self {
            instructions: Vec::new(),
            next_reg: 1,
            #[cfg(feature = "experimental")]
            profile: IsaProfile::Production,
            error: None,
            unpatched_calls: Vec::new(),
            struct_layouts: std::collections::HashMap::new(),
            struct_field_types: std::collections::HashMap::new(),
            function_returns: std::collections::HashMap::new(),
            witness_offsets: std::collections::HashMap::new(),
            function_arities: std::collections::HashMap::new(),
        }
    }

    pub fn new_with_profile(profile: IsaProfile) -> Self {
        #[cfg(not(feature = "experimental"))]
        let _ = profile;
        Self {
            instructions: Vec::new(),
            next_reg: 1,
            #[cfg(feature = "experimental")]
            profile,
            error: None,
            unpatched_calls: Vec::new(),
            struct_layouts: std::collections::HashMap::new(),
            struct_field_types: std::collections::HashMap::new(),
            function_returns: std::collections::HashMap::new(),
            witness_offsets: std::collections::HashMap::new(),
            function_arities: std::collections::HashMap::new(),
        }
    }

    pub fn generate(&mut self, contract: &Contract) -> Result<Vec<u64>, CompileError> {
        self.witness_offsets.clear();
        for (idx, w) in contract.witnesses.iter().enumerate() {
            if idx >= crate::MAX_WITNESS_SLOTS {
                return Err(CompileError::CodegenError(format!(
                    "witness count exceeds max {}",
                    crate::MAX_WITNESS_SLOTS
                )));
            }
            let offset = crate::WITNESS_BASE + (idx as i32) * 8;
            self.witness_offsets.insert(w.name.clone(), offset);
        }
        // The built-in `Digest4` struct that `hash4(...)` returns: the four
        // lanes of the machine's 256-bit hash. A user struct of that name is a
        // duplicate below.
        let digest_fields: Vec<String> = crate::DIGEST4_FIELDS
            .iter()
            .map(|f| (*f).to_string())
            .collect();
        self.struct_field_types.insert(
            crate::DIGEST4_STRUCT.to_string(),
            digest_fields
                .iter()
                .map(|f| (f.clone(), "u64".to_string()))
                .collect(),
        );
        self.struct_layouts
            .insert(crate::DIGEST4_STRUCT.to_string(), digest_fields);
        self.function_returns
            .insert("hash4".to_string(), crate::DIGEST4_STRUCT.to_string());
        // Populate struct layouts, refusing a repeated struct or field name:
        // the second declaration would silently replace the first layout.
        for s in &contract.structs {
            let mut fields = Vec::new();
            let mut types = std::collections::HashMap::new();
            for f in &s.fields {
                fields.push(f.name.clone());
                if types.insert(f.name.clone(), f.ty.clone()).is_some() {
                    return Err(CompileError::CodegenError(format!(
                        "duplicate field '{}' in struct '{}'",
                        f.name, s.name
                    )));
                }
            }
            if self.struct_layouts.insert(s.name.clone(), fields).is_some() {
                return Err(CompileError::CodegenError(format!(
                    "duplicate struct '{}'",
                    s.name
                )));
            }
            self.struct_field_types.insert(s.name.clone(), types);
        }
        let mut seen_storage = std::collections::HashSet::new();
        for field in &contract.storage {
            if !seen_storage.insert(field.name.as_str()) {
                return Err(CompileError::CodegenError(format!(
                    "duplicate storage field '{}'",
                    field.name
                )));
            }
        }
        for f in &contract.functions {
            if self
                .function_arities
                .insert(f.name.clone(), f.params.len())
                .is_some()
            {
                return Err(CompileError::CodegenError(format!(
                    "duplicate function '{}'",
                    f.name
                )));
            }
            if let Some(ret) = &f.return_type {
                self.function_returns.insert(f.name.clone(), ret.clone());
            }
        }

        self.emit(Opcode::Load, 31, 0, 0, crate::HEAP_BASE); // Initialize heap ptr!
        self.constrain_bool_witnesses(contract);
        let jump_to_main_idx = self.instructions.len();
        self.emit(Opcode::Call, 0, 0, 0, 0);
        self.emit(Opcode::Halt, 0, 0, 0, 0);

        let mut func_offsets = std::collections::HashMap::new();

        for func in &contract.functions {
            func_offsets.insert(func.name.clone(), self.instructions.len());
            self.generate_function(func, contract);
        }

        // Patch main call
        if let Some(main_idx) = func_offsets.get("main") {
            self.patch_jump(
                jump_to_main_idx,
                (*main_idx as i32) - (jump_to_main_idx as i32),
            );
        } else {
            self.error = Some(CompileError::CodegenError(
                "main function not found".to_string(),
            ));
        }

        let unpatched = std::mem::take(&mut self.unpatched_calls);
        for (call_idx, func_name) in unpatched {
            if let Some(target_idx) = func_offsets.get(&func_name) {
                self.patch_jump(call_idx, (*target_idx as i32) - (call_idx as i32));
            } else {
                self.error = Some(CompileError::CodegenError(format!(
                    "Undefined function {}",
                    func_name
                )));
            }
        }

        if let Some(err) = self.error.take() {
            Err(err)
        } else {
            Ok(self.instructions.clone())
        }
    }

    /// The prover writes the witness words, so the type of a `bool` one is a
    /// claim. Flags are combined with field arithmetic (`a + b`), where a
    /// "bool" of 5 stands for five of them: hold each to 0 or 1 before `main`.
    fn constrain_bool_witnesses(&mut self, contract: &Contract) {
        for w in contract.witnesses.iter().filter(|w| w.ty == "bool") {
            let Some(&offset) = self.witness_offsets.get(&w.name) else {
                continue;
            };
            let (value, check) = (1, 2);
            self.emit(Opcode::Load, value, 0, 0, offset);
            self.emit(Opcode::Load, value, value, 0, 0);
            self.emit(Opcode::Mul, check, value, value, 0);
            self.emit(Opcode::Eq, check, check, value, 0);
            self.emit(Opcode::Assert, 0, check, 0, 0);
        }
    }

    fn generate_function(&mut self, func: &Function, contract: &Contract) {
        if self.error.is_some() {
            return;
        }

        self.next_reg = 1;
        let mut scope: std::collections::HashMap<String, VarInfo> =
            std::collections::HashMap::new();

        let ret_addr_reg = self.alloc_reg();
        self.emit(Opcode::Pop, ret_addr_reg, 0, 0, 0);

        let mut param_regs = Vec::new();
        for _ in 0..func.params.len() {
            param_regs.push(self.alloc_reg());
        }

        for param_reg in param_regs.iter().rev() {
            self.emit(Opcode::Pop, *param_reg, 0, 0, 0);
        }

        for (param, reg) in func.params.iter().zip(param_regs.iter()) {
            // A parameter whose declared type names a struct holds a
            // Struct pointer - record that so `FieldAccess` on the
            // Parameter resolves against the correct layout.
            let struct_type = if self.struct_layouts.contains_key(&param.ty) {
                Some(param.ty.clone())
            } else {
                None
            };
            scope.insert(
                param.name.clone(),
                VarInfo {
                    reg: *reg,
                    struct_type,
                },
            );
        }

        self.emit(Opcode::Push, 0, ret_addr_reg, 0, 0);

        let mut storage_map = std::collections::HashMap::new();
        for (i, field) in contract.storage.iter().enumerate() {
            storage_map.insert(field.name.clone(), i as i32);
        }

        for stmt in &func.body {
            self.generate_stmt(stmt, &mut scope, &storage_map);
        }

        let temp = self.alloc_reg();
        self.emit(Opcode::Pop, temp, 0, 0, 0);
        let zero = self.alloc_reg();
        self.emit(Opcode::Load, zero, 0, 0, 0);
        self.emit(Opcode::Push, 0, zero, 0, 0);
        self.emit(Opcode::Push, 0, temp, 0, 0);
        self.emit(Opcode::Ret, 0, 0, 0, 0);
    }

    fn generate_stmt(
        &mut self,
        stmt: &Stmt,
        scope: &mut std::collections::HashMap<String, VarInfo>,
        storage: &std::collections::HashMap<String, i32>,
    ) {
        if self.error.is_some() {
            return;
        }

        let saved_reg = self.next_reg;

        match stmt {
            Stmt::Let(name, expr) => {
                // Resolve the bound struct type (if any) *before*
                // Generating the expression: the lookup is read-only on
                // The AST/scope and must not see the variable being
                // Defined. For a `StructLiteral` this is the literal's
                // Own type; for an `Ident` it is the aliased variable's
                // Recorded type; otherwise it is `None`.
                let struct_type = self.expr_struct_type(expr, scope);
                let mut reg = self.generate_expr(expr, scope, storage);
                // A register below `saved_reg` belongs to another variable
                // (`let b = a;`). Binding `b` to it would alias the two, so a
                // later `b = ..` would also change `a`. Copy the value.
                if reg < saved_reg {
                    let copy = self.alloc_reg();
                    self.emit(Opcode::Add, copy, reg, 0, 0);
                    reg = copy;
                }
                scope.insert(name.clone(), VarInfo { reg, struct_type });
                if reg >= saved_reg {
                    self.next_reg = reg + 1;
                } else {
                    self.next_reg = saved_reg;
                }
            }
            Stmt::Constrain(expr) => {
                let reg = self.generate_expr(expr, scope, storage);
                self.emit(Opcode::Assert, 0, reg, 0, 0);
                self.next_reg = saved_reg;
            }
            Stmt::StorageWrite(name, expr) => {
                let reg = self.generate_expr(expr, scope, storage);
                let slot = match storage.get(name) {
                    Some(s) => *s,
                    None => {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Unknown storage variable: {}",
                                name
                            )));
                        }
                        return;
                    }
                };
                self.emit(Opcode::SWrite, 0, reg, 0, slot);
                self.next_reg = saved_reg;
            }
            Stmt::MappingWrite(name, key, val) => {
                let base_slot = match storage.get(name) {
                    Some(s) => *s,
                    None => {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Unknown mapping variable: {}",
                                name
                            )));
                        }
                        return;
                    }
                };
                let key_reg = self.generate_expr(key, scope, storage);
                let val_reg = self.generate_expr(val, scope, storage);
                let entry = self.emit_map_entry(base_slot, key_reg);
                self.emit(Opcode::SWrite, 0, val_reg, entry.value_slot, -1);
                for (i, lane) in entry.lanes.iter().enumerate() {
                    let slot = self.alloc_reg();
                    self.emit(Opcode::Load, slot, 0, 0, (i + 1) as i32);
                    self.emit(Opcode::Add, slot, entry.value_slot, slot, 0);
                    self.emit(Opcode::SWrite, 0, *lane, slot, -1);
                }
                self.next_reg = saved_reg;
            }
            Stmt::Assign(name, expr) => {
                let reg = self.generate_expr(expr, scope, storage);
                let target_reg = match scope.get(name) {
                    Some(vi) => vi.reg,
                    None => {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Undefined variable: {}",
                                name
                            )));
                        }
                        return;
                    }
                };
                self.emit(Opcode::Add, target_reg, reg, 0, 0);
                self.next_reg = saved_reg;
            }
            Stmt::If(cond, then_branch, else_branch) => {
                let cond_reg = self.generate_expr(cond, scope, storage);
                let jump_to_then_idx = self.instructions.len();
                self.emit(Opcode::Jnz, 0, cond_reg, 0, 0);
                self.next_reg = saved_reg;

                // Each branch gets a child scope, as sema checks: a `let` in a
                // branch must not replace an outer variable.
                if let Some(eb) = else_branch {
                    let mut else_scope = scope.clone();
                    for s in eb {
                        self.generate_stmt(s, &mut else_scope, storage);
                    }
                }
                // A `let` in a branch is invisible after it (child scope), so
                // its register is free again: the then branch starts where
                // the else branch started, and nothing leaks past the `if`.
                self.next_reg = saved_reg;
                let jump_to_end_idx = self.instructions.len();
                self.emit(Opcode::Jmp, 0, 0, 0, 0);

                let then_start_idx = self.instructions.len();
                let mut then_scope = scope.clone();
                for s in then_branch {
                    self.generate_stmt(s, &mut then_scope, storage);
                }
                let end_idx = self.instructions.len();
                self.next_reg = saved_reg;

                self.patch_jump(
                    jump_to_then_idx,
                    (then_start_idx as i32) - (jump_to_then_idx as i32),
                );
                self.patch_jump(jump_to_end_idx, (end_idx as i32) - (jump_to_end_idx as i32));
            }
            Stmt::While(cond, body) => {
                let start_idx = self.instructions.len();
                let cond_reg = self.generate_expr(cond, scope, storage);

                let jump_to_body_idx = self.instructions.len();
                self.emit(Opcode::Jnz, 0, cond_reg, 0, 0);
                self.next_reg = saved_reg;

                let jump_to_end_idx = self.instructions.len();
                self.emit(Opcode::Jmp, 0, 0, 0, 0);

                let body_start_idx = self.instructions.len();
                let mut body_scope = scope.clone();
                for s in body {
                    self.generate_stmt(s, &mut body_scope, storage);
                }

                let current_idx = self.instructions.len();
                self.emit(
                    Opcode::Jmp,
                    0,
                    0,
                    0,
                    (start_idx as i32) - (current_idx as i32),
                );

                let end_idx = self.instructions.len();
                // The body's `let`s end with the body.
                self.next_reg = saved_reg;
                self.patch_jump(
                    jump_to_body_idx,
                    (body_start_idx as i32) - (jump_to_body_idx as i32),
                );
                self.patch_jump(jump_to_end_idx, (end_idx as i32) - (jump_to_end_idx as i32));
            }
            Stmt::Match { scrutinee, arms } => {
                // Pattern matching codegen. ZK-circuit-friendly
                // Linear jump chain - at most one arm body executes per
                // Match, so the prover's trace records exactly one
                // Branch (no non-determinism).
                //
                // Layout per arm (integer pattern):
                //     Load tmp, <pattern_literal>
                //     Sub diff, scrutinee, tmp
                //     Jnz body, diff, _, _       ; jump if diff == 0 (match)
                //     <body statements>
                //     Jmp end
                //
                // Layout per arm (wildcard `_`):
                //     Jmp body ; unconditional
                //     <body statements>
                //     Jmp end
                //
                // The semantic analyzer enforces that the last arm is a
                // Wildcard (otherwise the chain has no fall-through
                // Termination, which is undefined).
                let scrutinee_reg = self.generate_expr(scrutinee, scope, storage);
                // A temporary scrutinee register (storage read, call result,
                // arithmetic) sits at or above `saved_reg`. Keep it reserved
                // for the whole chain, or the pattern Load would overwrite it.
                let arm_base = if scrutinee_reg >= saved_reg {
                    scrutinee_reg + 1
                } else {
                    saved_reg
                };
                self.next_reg = arm_base;

                // Placeholder jumps to the per-arm body, patched once we
                // Know where the body starts. Using `Option<usize>`
                // Keeps the wildcard and integer-pattern cases
                // Symmetric without an extra struct field.
                let mut pending_skip: Option<usize> = None;
                let mut end_jump_indices: Vec<usize> = Vec::new();

                // Security review (HIGH): the Jnz target was being patched to the arm
                // BODY - so the body also ran when "not equal"
                // (the first integer arm executes without looking at the scrutinee). The
                // correct shape: the failure jump goes to the NEXT arm's test; the last
                // arm's goes to the end of the match.
                for arm in arms {
                    let test_start = self.instructions.len();
                    // The previous arm's failure jump goes to this arm's test.
                    if let Some(prev) = pending_skip.take() {
                        self.patch_jump(prev, (test_start as i32) - (prev as i32));
                    }
                    match &arm.pattern {
                        MatchPattern::IntLit(val) => {
                            // Build the pattern like any integer literal: it is
                            // range checked against the field modulus and wide
                            // values are split, not cut to an i32 immediate.
                            let pat_reg = self.generate_expr(&Expr::Int(*val), scope, storage);
                            let diff_reg = self.alloc_reg();
                            self.emit(Opcode::Sub, diff_reg, scrutinee_reg, pat_reg, 0);
                            let placeholder = self.instructions.len();
                            self.emit(Opcode::Jnz, 0, diff_reg, 0, 0);
                            // The target is not known yet (the next arm's test).
                            pending_skip = Some(placeholder);
                            self.next_reg = arm_base;
                        }
                        MatchPattern::Wildcard => {
                            // No test: if the previous arms did not hold, control falls
                            // through here naturally; pending_skip was already patched
                            // to this test_start above.
                        }
                    }

                    // Body of this arm.
                    // Sema scopes an arm's bindings to the arm. Use a child
                    // scope so an arm `let` cannot replace an outer variable.
                    let mut arm_scope = scope.clone();
                    for s in &arm.body {
                        self.generate_stmt(s, &mut arm_scope, storage);
                    }
                    // After the body, jump to the end of the match.
                    let end_jump = self.instructions.len();
                    self.emit(Opcode::Jmp, 0, 0, 0, 0);
                    end_jump_indices.push(end_jump);
                    self.next_reg = arm_base;
                }
                // The last arm's failure jump also goes to the end of the match.
                if let Some(last) = pending_skip.take() {
                    end_jump_indices.push(last);
                }

                // Patch every arm's end-jump to the instruction after
                // The last arm body. This is the natural "match result"
                // Site - the caller is expected to use the produced
                // Register if the match ever grows a value.
                let end_idx = self.instructions.len();
                for idx in end_jump_indices {
                    self.patch_jump(idx, (end_idx as i32) - (idx as i32));
                }
                self.next_reg = saved_reg;
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                let start_reg = self.generate_expr(start, scope, storage);
                let mut end_reg = self.generate_expr(end, scope, storage);
                // Snapshot the bound when it is a variable's own register, so
                // an assignment in the body cannot move it (the IR lowering
                // also evaluates the bound once).
                if end_reg < saved_reg {
                    let copy = self.alloc_reg();
                    self.emit(Opcode::Add, copy, end_reg, 0, 0);
                    end_reg = copy;
                }
                let loop_reg = self.alloc_reg();
                self.emit(Opcode::Add, loop_reg, start_reg, 0, 0);
                self.next_reg = loop_reg + 1; // loop var is kept!

                let mut inner_scope = scope.clone();
                inner_scope.insert(
                    var.clone(),
                    VarInfo {
                        reg: loop_reg,
                        struct_type: None, // loop counter is a scalar
                    },
                );

                let start_idx = self.instructions.len();

                let inner_saved = self.next_reg;
                let cond_reg = self.alloc_reg();
                self.emit(Opcode::Lt, cond_reg, loop_reg, end_reg, 0);

                let jump_to_body_idx = self.instructions.len();
                self.emit(Opcode::Jnz, 0, cond_reg, 0, 0);
                self.next_reg = inner_saved;

                let jump_to_end_idx = self.instructions.len();
                self.emit(Opcode::Jmp, 0, 0, 0, 0);

                let body_start_idx = self.instructions.len();
                for s in body {
                    self.generate_stmt(s, &mut inner_scope, storage);
                }

                let one_reg = self.alloc_reg();
                self.emit(Opcode::Load, one_reg, 0, 0, 1);
                self.emit(Opcode::Add, loop_reg, loop_reg, one_reg, 0);
                self.next_reg = inner_saved;

                let current_idx = self.instructions.len();
                self.emit(
                    Opcode::Jmp,
                    0,
                    0,
                    0,
                    (start_idx as i32) - (current_idx as i32),
                );

                let end_idx = self.instructions.len();
                self.patch_jump(
                    jump_to_body_idx,
                    (body_start_idx as i32) - (jump_to_body_idx as i32),
                );
                self.patch_jump(jump_to_end_idx, (end_idx as i32) - (jump_to_end_idx as i32));

                self.next_reg = saved_reg;
            }
            Stmt::Return(expr) => {
                let temp = self.alloc_reg();
                self.emit(Opcode::Pop, temp, 0, 0, 0);

                if let Some(e) = expr {
                    let reg = self.generate_expr(e, scope, storage);
                    self.emit(Opcode::Push, 0, reg, 0, 0);
                } else {
                    let zero = self.alloc_reg();
                    self.emit(Opcode::Load, zero, 0, 0, 0);
                    self.emit(Opcode::Push, 0, zero, 0, 0);
                }

                self.emit(Opcode::Push, 0, temp, 0, 0);
                self.emit(Opcode::Ret, 0, 0, 0, 0);
                self.next_reg = saved_reg;
            }
            Stmt::Emit(_name, args) => {
                for arg in args {
                    let reg = self.generate_expr(arg, scope, storage);
                    self.emit(Opcode::Log, 0, reg, 0, 0);
                }
                self.next_reg = saved_reg;
            }
            Stmt::Expr(expr) => {
                self.generate_expr(expr, scope, storage);
                self.next_reg = saved_reg;
            }
        }
    }

    fn patch_jump(&mut self, idx: usize, offset: i32) {
        if self.error.is_some() {
            return;
        }
        let Some(&inst_raw) = self.instructions.get(idx) else {
            self.error = Some(CompileError::CodegenError(format!(
                "patch_jump: instruction index {idx} out of bounds"
            )));
            return;
        };
        let mut inst = match Instruction::decode_any(inst_raw) {
            Ok(i) => i,
            Err(_) => {
                if self.error.is_none() {
                    self.error = Some(CompileError::CodegenError(
                        "patch_jump: failed to decode instruction".to_string(),
                    ));
                }
                return;
            }
        };
        inst.imm = offset;
        match inst.try_encode() {
            Ok(encoded) => self.instructions[idx] = encoded,
            Err(e) => {
                self.error = Some(CompileError::CodegenError(format!(
                    "patch_jump: failed to encode instruction: {e}"
                )));
            }
        }
    }

    /// Best-effort static resolution of the struct type an expression
    /// Evaluates to. Used by `FieldAccess` to pick the correct struct
    /// Layout. Returns `None` when the type cannot be determined (scalar
    /// Expressions, or a nested field access whose intermediate type is
    /// Not tracked), in which case the caller falls back to the legacy
    /// Layout scan. Mirrors how the semantic analyzer derives
    /// `Type::Struct(name)` for these same expression forms.
    fn expr_struct_type(
        &self,
        expr: &Expr,
        scope: &std::collections::HashMap<String, VarInfo>,
    ) -> Option<String> {
        match expr {
            Expr::StructLiteral(name, _) => Some(name.clone()),
            Expr::Ident(name) => scope.get(name).and_then(|vi| vi.struct_type.clone()),
            // `b.a.q`: the type of `b.a` is the declared type of field `a`
            // in `b`'s struct, when that type is itself a struct.
            Expr::FieldAccess(base, field) => {
                let base_type = self.expr_struct_type(base, scope)?;
                let field_type = self.struct_field_types.get(&base_type)?.get(field)?;
                self.struct_layouts
                    .contains_key(field_type)
                    .then(|| field_type.clone())
            }
            // `f().x`: the declared return type of `f`, when it is a struct.
            Expr::Call(name, _) => {
                let ret = self.function_returns.get(name)?;
                self.struct_layouts.contains_key(ret).then(|| ret.clone())
            }
            _ => None,
        }
    }

    fn generate_expr(
        &mut self,
        expr: &Expr,
        scope: &std::collections::HashMap<String, VarInfo>,
        storage: &std::collections::HashMap<String, i32>,
    ) -> u8 {
        if self.error.is_some() {
            return 0;
        }

        match expr {
            Expr::Int(val) => {
                let v = *val;
                // The VM and STARK AIR operate over the Goldilocks field
                // (mod P = 2^64 - 2^32 + 1), so every value must be a
                // Canonical field element (< P). A literal >= P is not
                // Representable as itself - field arithmetic would silently
                // Reduce it to `v mod P` - so reject it at compile time
                // Instead, making the out-of-range value explicit.
                const GOLDILOCKS_P: u64 = 18446744069414584321;
                if v >= GOLDILOCKS_P {
                    if self.error.is_none() {
                        self.error = Some(CompileError::CodegenError(format!(
                            "integer literal {} exceeds the Goldilocks field modulus (max {})",
                            v,
                            GOLDILOCKS_P - 1
                        )));
                    }
                    return 0;
                }
                if v <= i32::MAX as u64 {
                    let reg = self.alloc_reg();
                    self.emit(Opcode::Load, reg, 0, 0, v as i32);
                    reg
                } else {
                    // Values larger than i32::MAX cannot be encoded in a
                    // Single Load immediate. We decompose them into three
                    // Base-2^30 digits:
                    //   V = high * 2^60 + mid * 2^30 + low
                    // Where each digit fits in a signed i32 immediate.
                    // Covers the full u64 range:
                    //   High in [0, 15], mid/low in [0, 2^30 - 1].
                    let chunks = [
                        ((v >> 60) & 0xF) as i32,
                        ((v >> 30) & 0x3FFFFFFF) as i32,
                        (v & 0x3FFFFFFF) as i32,
                    ];
                    let reg = self.alloc_reg();
                    let shift_reg = self.alloc_reg();
                    self.emit(Opcode::Load, shift_reg, 0, 0, 1073741824); // 2^30
                    let temp_reg = self.alloc_reg();

                    let mut started = false;
                    for chunk in chunks {
                        if chunk > 0 || started {
                            if started {
                                self.emit(Opcode::Mul, reg, reg, shift_reg, 0);
                                if chunk > 0 {
                                    self.emit(Opcode::Load, temp_reg, 0, 0, chunk);
                                    self.emit(Opcode::Add, reg, reg, temp_reg, 0);
                                }
                            } else {
                                started = true;
                                self.emit(Opcode::Load, reg, 0, 0, chunk);
                            }
                        }
                    }
                    reg
                }
            }
            Expr::Ident(name) => match scope.get(name) {
                Some(vi) => vi.reg,
                None => {
                    if let Some(&offset) = self.witness_offsets.get(name) {
                        let addr_reg = self.alloc_reg();
                        self.emit(Opcode::Load, addr_reg, 0, 0, offset);
                        let val_reg = self.alloc_reg();
                        self.emit(Opcode::Load, val_reg, addr_reg, 0, 0);
                        val_reg
                    } else {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Undefined variable in codegen: {}",
                                name
                            )));
                        }
                        0
                    }
                }
            },
            Expr::WitnessRead(name) => {
                if let Some(&offset) = self.witness_offsets.get(name) {
                    let addr_reg = self.alloc_reg();
                    self.emit(Opcode::Load, addr_reg, 0, 0, offset);
                    let val_reg = self.alloc_reg();
                    self.emit(Opcode::Load, val_reg, addr_reg, 0, 0);
                    val_reg
                } else {
                    if self.error.is_none() {
                        self.error = Some(CompileError::CodegenError(format!(
                            "Unknown witness field in codegen: {}",
                            name
                        )));
                    }
                    0
                }
            }
            Expr::StorageRead(name) => {
                let reg = self.alloc_reg();
                let slot = match storage.get(name) {
                    Some(s) => *s,
                    None => {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Unknown storage variable in codegen: {}",
                                name
                            )));
                        }
                        return 0;
                    }
                };
                self.emit(Opcode::SRead, reg, 0, 0, slot);
                reg
            }
            Expr::MappingRead(name, key) => {
                let base_slot = match storage.get(name) {
                    Some(s) => *s,
                    None => {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Unknown mapping in codegen: {}",
                                name
                            )));
                        }
                        return 0;
                    }
                };
                let saved_next_reg = self.next_reg;
                let key_reg = self.generate_expr(key, scope, storage);
                let entry = self.emit_map_entry(base_slot, key_reg);
                let value = self.alloc_reg();
                self.emit(Opcode::SRead, value, 0, entry.value_slot, -1);
                // An empty entry reads as zero whatever its value slot holds.
                self.emit(Opcode::Mul, value, value, entry.owned, 0);
                let res_reg = if saved_next_reg < 31 {
                    saved_next_reg
                } else {
                    value
                };
                if res_reg != value {
                    self.emit(Opcode::Add, res_reg, value, 0, 0);
                }
                self.next_reg = res_reg + 1;
                res_reg
            }
            Expr::StructLiteral(name, fields) => {
                let saved_next_reg = self.next_reg;
                let ptr_reg = self.alloc_reg();
                self.emit(Opcode::Add, ptr_reg, 31, 0, 0); // copy heap ptr to ptr_reg

                // Store each field at its *declared* offset (looked up
                // From the struct layout) rather than at the position it
                // Happens to occupy in the literal. `FieldAccess` reads
                // By declaration order, so the two must agree; storing by
                // Literal order silently swapped values whenever a literal
                // Listed its fields in a different order than the struct
                // Declaration. The layout is cloned so the immutable
                // Lookup does not overlap the mutable `generate_expr`
                // Calls below.
                let layout: Option<Vec<String>> = self.struct_layouts.get(name).cloned();

                // Reserve the block *before* the field values are evaluated.
                // A field value can allocate too (a nested literal or a call
                // That builds a struct); bumping the heap pointer afterwards
                // Placed the inner object at the outer object's address.
                // Allocate the full *declared* struct size (not the
                // Literal's field count) so the block is correctly sized
                // Regardless of the order the literal lists its fields.
                // Falls back to the literal count when the layout is
                // Unknown.
                let size_words = layout.as_ref().map_or(fields.len(), |fs| fs.len());
                let size_reg = self.alloc_reg();
                self.emit(Opcode::Load, size_reg, 0, 0, (size_words * 8) as i32);
                self.emit(Opcode::Add, 31, 31, size_reg, 0); // bump heap pointer
                self.next_reg = ptr_reg + 1;

                let mut field_vals: Vec<(usize, u8)> = Vec::new();
                for (fname, val) in fields {
                    let val_reg = self.generate_expr(val, scope, storage);
                    let offset = match layout
                        .as_ref()
                        .and_then(|fs| fs.iter().position(|f| f == fname))
                    {
                        Some(idx) => idx * 8,
                        None => {
                            // Sema rejects literals naming a field the
                            // Struct does not declare; defense in depth.
                            // Fall back to the next positional slot so
                            // Fields never overlap.
                            if self.error.is_none() {
                                self.error = Some(CompileError::CodegenError(format!(
                                    "Field '{}' not found in struct '{}' literal",
                                    fname, name
                                )));
                            }
                            field_vals.len() * 8
                        }
                    };
                    field_vals.push((offset, val_reg));
                }

                for (offset, val_reg) in field_vals {
                    self.emit(Opcode::Store, 0, ptr_reg, val_reg, offset as i32);
                }

                self.next_reg = saved_next_reg;
                let res_reg = self.alloc_reg();
                self.emit(Opcode::Add, res_reg, ptr_reg, 0, 0); // return pointer
                res_reg
            }
            Expr::FieldAccess(base, field) => {
                // Resolve the base's struct type *before* generating it
                // (the lookup is read-only on the AST/scope).
                let struct_type = self.expr_struct_type(base, scope);
                let base_reg = self.generate_expr(base, scope, storage);
                let res_reg = self.alloc_reg();

                let offset = match struct_type
                    .as_ref()
                    .and_then(|name| self.struct_layouts.get(name))
                {
                    // Type-aware path: resolve the offset within the
                    // Base's *actual* struct layout. This stays correct
                    // When several structs declare a field with the same
                    // Name at different positions - the old code scanned
                    // Every layout and took the first hit, which is both
                    // Wrong and (hash-map iteration order) non-deterministic.
                    Some(fields) => match fields.iter().position(|f| f == field) {
                        Some(idx) => idx * 8,
                        None => {
                            // The semantic analyzer rejects field access
                            // On a struct that lacks the field, so this
                            // Is pure defense in depth.
                            if self.error.is_none() {
                                // Unwrapping here would panic while building
                                // the message for another error, turning a
                                // rejected program into a dead compiler.
                                self.error = Some(CompileError::CodegenError(format!(
                                    "Field '{}' not found in struct '{}'",
                                    field,
                                    struct_type.as_deref().unwrap_or("<unknown>")
                                )));
                            }
                            0
                        }
                    },
                    // The base's type is not known to be a struct. This
                    // used to fall back to a scan over every layout for
                    // the first one naming the field, which guessed the
                    // offset and, `HashMap` iteration being unordered,
                    // guessed differently from one run to the next: two
                    // nodes compiling the same contract could disagree on
                    // the program hash. A nested access is resolved above
                    // through the declared field types; what reaches here
                    // is a field read the compiler cannot place, and that
                    // is refused rather than guessed.
                    None => {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "Field '{}' read on a value whose struct type is not known; \
                                 the layout cannot be resolved",
                                field
                            )));
                        }
                        0
                    }
                };

                self.emit(Opcode::Load, res_reg, base_reg, 0, offset as i32);
                res_reg
            }
            Expr::Binary(left, op, right) => {
                let saved1 = self.next_reg;
                let l_reg = self.generate_expr(left, scope, storage);
                let saved2 = self.next_reg;
                let r_reg = self.generate_expr(right, scope, storage);

                let res_reg = if l_reg >= saved1 {
                    l_reg
                } else if r_reg >= saved2 {
                    r_reg
                } else {
                    self.alloc_reg()
                };

                let opcode = match op {
                    BinOp::Add => Opcode::Add,
                    BinOp::Sub => Opcode::Sub,
                    BinOp::Mul => Opcode::Mul,
                    BinOp::Div => Opcode::Div,
                    BinOp::Eq => Opcode::Eq,
                    BinOp::Neq => Opcode::Neq,
                    BinOp::Lt => Opcode::Lt,
                    BinOp::Gt => Opcode::Gt,
                    BinOp::Lte => Opcode::Lte,
                    BinOp::Gte => Opcode::Gte,
                };

                self.emit(opcode, res_reg, l_reg, r_reg, 0);
                self.next_reg = std::cmp::max(res_reg + 1, saved1);
                res_reg
            }
            Expr::Call(name, args) => {
                // A builtin called with the wrong number of arguments is a
                // compile error, never an index past the argument list.
                let builtin_arity = match name.as_str() {
                    "poseidon" => Some(2),
                    "msg::sender" | "msg::nonce" | "block::number" => Some(0),
                    "verify_merkle_proof" => Some(1),
                    _ => None,
                };
                if let Some(expected) = builtin_arity {
                    if args.len() != expected {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "{name} expects {expected} argument(s), got {}",
                                args.len()
                            )));
                        }
                        return 0;
                    }
                }
                if name == "hash4" {
                    return self.generate_hash4_call(args, scope, storage);
                }
                if name == "poseidon" {
                    let saved1 = self.next_reg;
                    let r1 = self.generate_expr(&args[0], scope, storage);
                    let saved2 = self.next_reg;
                    let r2 = self.generate_expr(&args[1], scope, storage);

                    let res = if r1 >= saved1 {
                        r1
                    } else if r2 >= saved2 {
                        r2
                    } else {
                        self.alloc_reg()
                    };

                    self.emit(Opcode::Poseidon, res, r1, r2, 0);
                    self.next_reg = std::cmp::max(res + 1, saved1);
                    res
                } else if name == "msg::sender" {
                    let res = self.alloc_reg();
                    self.emit(Opcode::Syscall, res, 0, 0, 1);
                    res
                } else if name == "msg::nonce" {
                    let res = self.alloc_reg();
                    self.emit(Opcode::Syscall, res, 0, 0, 3);
                    res
                } else if name == "block::number" {
                    let res = self.alloc_reg();
                    self.emit(Opcode::Syscall, res, 0, 0, 2);
                    res
                } else if name == "verify_merkle_proof" {
                    // The VM's VerifyMerkle opcode takes only the address of the
                    // path window, as an immediate (`imm`); `rs1` and `rs2` are not
                    // read.
                    // The path
                    // Address must therefore be a compile-time constant
                    // That fits in a signed 32-bit offset.
                    // Reject dynamic expressions and out-of-range literals
                    // Explicitly instead of silently truncating a register
                    // Number (the old `r_path as i32` bug).
                    let path_addr = match &args[0] {
                        Expr::Int(v) => *v,
                        _ => {
                            if self.error.is_none() {
                                self.error = Some(CompileError::CodegenError(
                                    "verify_merkle_proof path argument must be a compile-time constant address fitting in i32".to_string(),
                                ));
                            }
                            return 0;
                        }
                    };
                    if path_addr > i32::MAX as u64 {
                        if self.error.is_none() {
                            self.error = Some(CompileError::CodegenError(format!(
                                "verify_merkle_proof path address {} exceeds i32::MAX",
                                path_addr
                            )));
                        }
                        return 0;
                    }

                    if Opcode::VerifyMerkle.requires_mainnet_activation() {
                        tracing::debug!(
                            "verify_merkle_proof emits VerifyMerkle (requires MainnetActivation; active under default profile)"
                        );
                    }
                    let res = self.alloc_reg();
                    self.emit(Opcode::VerifyMerkle, res, 0, 0, path_addr as i32);
                    res
                } else {
                    if let Some(&expected) = self.function_arities.get(name) {
                        if args.len() != expected {
                            if self.error.is_none() {
                                self.error = Some(CompileError::CodegenError(format!(
                                    "function '{name}' expects {expected} arguments, got {}",
                                    args.len()
                                )));
                            }
                            return 0;
                        }
                    }
                    let saved_next_reg = self.next_reg;
                    for r in 1..saved_next_reg {
                        self.emit(Opcode::Push, 0, r, 0, 0);
                    }

                    let mut arg_regs = Vec::new();
                    for arg in args {
                        arg_regs.push(self.generate_expr(arg, scope, storage));
                    }
                    for arg_reg in arg_regs {
                        self.emit(Opcode::Push, 0, arg_reg, 0, 0);
                    }

                    let call_idx = self.instructions.len();
                    self.emit(Opcode::Call, 0, 0, 0, 0);
                    self.unpatched_calls.push((call_idx, name.clone()));

                    self.next_reg = saved_next_reg;
                    let res_reg = self.alloc_reg();
                    self.emit(Opcode::Pop, res_reg, 0, 0, 0);

                    for r in (1..saved_next_reg).rev() {
                        self.emit(Opcode::Pop, r, 0, 0, 0);
                    }

                    res_reg
                }
            }
        }
    }

    /// `hash4(tag, w1, .., wn)`: the machine's 256-bit hash, the same value
    /// as `bud_vm::hash4(tag, &[w1, .., wn])`, returned as a pointer to a
    /// fresh `Digest4 { l0, l1, l2, l3 }` on the heap.
    fn generate_hash4_call(
        &mut self,
        args: &[Expr],
        scope: &std::collections::HashMap<String, VarInfo>,
        storage: &std::collections::HashMap<String, i32>,
    ) -> u8 {
        if args.is_empty() || args.len() > crate::HASH4_MAX_WORDS + 1 {
            if self.error.is_none() {
                self.error = Some(CompileError::CodegenError(format!(
                    "hash4 takes a tag and 0 to {} words, got {} argument(s)",
                    crate::HASH4_MAX_WORDS,
                    args.len()
                )));
            }
            return 0;
        }
        let saved_next_reg = self.next_reg;
        // Every argument is evaluated before the hash starts: a call inside an
        // argument could use the hash accumulator too.
        let mut regs = Vec::with_capacity(args.len());
        for arg in args {
            let r = self.generate_expr(arg, scope, storage);
            // A temporary result stays allocated so a later argument cannot
            // reuse its register; a variable's register is stable already.
            if r >= saved_next_reg && self.next_reg <= r {
                self.next_reg = r + 1;
            }
            regs.push(r);
        }
        self.emit_wide_hash(regs[0], &regs[1..]);
        let ptr = self.alloc_reg();
        self.emit(Opcode::Add, ptr, 31, 0, 0);
        let size = self.alloc_reg();
        self.emit(Opcode::Load, size, 0, 0, 32);
        self.emit(Opcode::Add, 31, 31, size, 0);
        let lane = size;
        for i in 0..4 {
            self.emit(Opcode::HashSqueeze, lane, 0, 0, 0);
            self.emit(Opcode::Store, 0, ptr, lane, i * 8);
        }
        let res = if saved_next_reg < 31 {
            saved_next_reg
        } else {
            ptr
        };
        if res != ptr {
            self.emit(Opcode::Add, res, ptr, 0, 0);
        }
        self.next_reg = res + 1;
        res
    }

    /// The wide hash over registers that already hold the tag and the words:
    /// `HashInit`, `HashAbsorb(tag, n)`, one `HashAbsorb` per pair of words,
    /// an odd tail padded with `r0`. The accumulator then holds
    /// `bud_vm::hash4(tag, words)`.
    fn emit_wide_hash(&mut self, tag_reg: u8, words: &[u8]) {
        let len_reg = self.alloc_reg();
        self.emit(Opcode::Load, len_reg, 0, 0, words.len() as i32);
        self.emit(Opcode::HashInit, 0, 0, 0, 0);
        self.emit(Opcode::HashAbsorb, 0, tag_reg, len_reg, 0);
        for pair in words.chunks(2) {
            let second = pair.get(1).copied().unwrap_or(0);
            self.emit(Opcode::HashAbsorb, 0, pair[0], second, 0);
        }
    }

    /// The storage entry of `map[key]`, bound to the key at 256 bits.
    ///
    /// The entry is `d = hash4(MAP_ENTRY_TAG, [base_slot, key])`. Its block
    /// is eight slots at `8 * (d0 & (2^60 - 1))`: the value, then the four
    /// lanes of `d`. A block whose four lane slots are zero is empty; one whose
    /// lanes equal `d` belongs to this key; anything else belongs to another
    /// key whose 60-bit block index collided with this one, and the access
    /// fails an `Assert`. A block is therefore never shared by two keys unless
    /// their full 256-bit digests are equal, so finding two keys for one slot
    /// costs a 256-bit collision, not the 64-bit one a single `Poseidon` lane
    /// gave.
    fn emit_map_entry(&mut self, base_slot: i32, key_reg: u8) -> MapEntry {
        let base_reg = self.alloc_reg();
        self.emit(Opcode::Load, base_reg, 0, 0, base_slot);
        let tag_reg = self.generate_expr(
            &Expr::Int(crate::MAP_ENTRY_TAG),
            &Default::default(),
            &Default::default(),
        );
        self.emit_wide_hash(tag_reg, &[base_reg, key_reg]);
        let lanes = [
            self.alloc_reg(),
            self.alloc_reg(),
            self.alloc_reg(),
            self.alloc_reg(),
        ];
        for lane in lanes {
            self.emit(Opcode::HashSqueeze, lane, 0, 0, 0);
        }
        let value_slot = self.alloc_reg();
        let mask = self.generate_expr(
            &Expr::Int(crate::MAP_BLOCK_INDEX_MASK),
            &Default::default(),
            &Default::default(),
        );
        self.emit(Opcode::And, value_slot, lanes[0], mask, 0);
        let eight = self.alloc_reg();
        self.emit(Opcode::Load, eight, 0, 0, 8);
        self.emit(Opcode::Mul, value_slot, value_slot, eight, 0);
        let owned = self.alloc_reg();
        let empty = self.alloc_reg();
        self.emit(Opcode::Load, owned, 0, 0, 1);
        self.emit(Opcode::Load, empty, 0, 0, 1);
        let slot = self.alloc_reg();
        let held = self.alloc_reg();
        let same = self.alloc_reg();
        for (i, lane) in lanes.iter().enumerate() {
            self.emit(Opcode::Load, slot, 0, 0, (i + 1) as i32);
            self.emit(Opcode::Add, slot, value_slot, slot, 0);
            self.emit(Opcode::SRead, held, 0, slot, -1);
            self.emit(Opcode::Eq, same, held, *lane, 0);
            self.emit(Opcode::Mul, owned, owned, same, 0);
            self.emit(Opcode::Eq, same, held, 0, 0);
            self.emit(Opcode::Mul, empty, empty, same, 0);
        }
        // `owned` and `empty` are each 0 or 1 and are both 1 only for an
        // all-zero digest; their sum is zero exactly when another key holds
        // the block.
        self.emit(Opcode::Add, same, owned, empty, 0);
        self.emit(Opcode::Assert, 0, same, 0, 0);
        MapEntry {
            value_slot,
            lanes,
            owned,
        }
    }

    fn alloc_reg(&mut self) -> u8 {
        if self.next_reg >= 31 {
            if self.error.is_none() {
                self.error = Some(CompileError::RegisterExhausted);
            }
            return 30; // 31 is reserved for heap ptr
        }
        let r = self.next_reg;
        self.next_reg += 1;
        r
    }

    fn emit(&mut self, opcode: Opcode, rd: u8, rs1: u8, rs2: u8, imm: i32) {
        if opcode.is_experimental() {
            #[cfg(not(feature = "experimental"))]
            {
                if self.error.is_none() {
                    self.error = Some(CompileError::ExperimentalOpcodeDisabled(format!(
                        "Opcode {:?} is experimental and disabled in production",
                        opcode
                    )));
                }
                return;
            }

            #[cfg(feature = "experimental")]
            if self.profile == IsaProfile::Production {
                if self.error.is_none() {
                    self.error = Some(CompileError::ExperimentalOpcodeDisabled(format!(
                        "Opcode {:?} is experimental and disabled in production",
                        opcode
                    )));
                }
                return;
            }
        }

        let inst = Instruction {
            opcode,
            rd,
            rs1,
            rs2,
            imm,
        };
        match inst.try_encode() {
            Ok(encoded) => self.instructions.push(encoded),
            Err(e) => {
                // Never emit the all-ones sentinel `encode` falls back to: a
                // program word nobody can decode is a compile error.
                if self.error.is_none() {
                    self.error = Some(CompileError::CodegenError(format!(
                        "failed to encode {opcode:?}: {e}"
                    )));
                }
                self.instructions.push(0);
            }
        }
    }
}

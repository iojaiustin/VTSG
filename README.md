# VTSG - sanitizer-adequacy fork

Fork of NIST's [Vulnerability Test Suite Generator](https://github.com/usnistgov/VTSG),
extended to emit **sanitizer-adequacy** training data.

Upstream VTSG generates *detection* corpora: each case is safe or unsafe, and
safety is a disjunction over input/filter/sink/eq flaws. That answers "is there a
flaw?" - it does **not** answer "a sanitizer is present; does it hold for this
sink's context?". This fork adds that axis: the **same** sanitizer is safe or
unsafe depending only on the surrounding context.

The mechanism is CWE-agnostic - a filter×sink override keyed on context. The
context axis differs per class (SQL quote-context for CWE-89, HTML output
sub-context for CWE-79, etc.); each class is wired by adding its escaper/encoder
filters, its context-bearing sink constructions, and the matching `interaction_safety`
clause. **CWE-89 (SQL quote-context) and CWE-79 (HTML output-context) are
implemented**; further classes follow the same pattern.

## What diverges from upstream

### 1. `src/test_case.py` - `interaction_safety(filter, sink)`
A filter×sink override consulted at the top of `is_safe_selection()`, before the
normal disjunction. It keys on **context**, not on exact names, so a new framework
sanitizer recombining the same primitives is classified without a name entry. It
dispatches per CWE on the sink's `flaw_type` and returns `None` outside a class's scope.

CWE-89 (SQL quote-context):
- escaper filter + sink module_description contains `simple_quote` -> **safe**
- escaper filter + module_description contains `no_quote` -> **unsafe**
- otherwise -> `None` (fall through to upstream logic)

`ESCAPERS = {func_mysql_real_escape, func_mysqli_real_escape}`. Encodes the real
rule: `*_real_escape_string` is sound only *inside* a quoted string and injectable
when spliced bare - the context distinction upstream has no term for. A new class
adds its own clause (e.g. an encoder set keyed on body/attribute/script context)
and returns `None` outside its scope.

CWE-79 (HTML output-context) - adequacy = **encoder quote-flag × output context**:
- encoder by substring: `entquotes` (ENT_QUOTES, escapes `'` and `"`), `noquotes`
  (ENT_NOQUOTES, neither quote), else default / ENT_COMPAT (`"` only); `no_encoding`
  -> `None` (falls through to the disjunction -> unsafe)
- `body` -> **safe** (every encoder escapes `< > &`, ENT_NOQUOTES included)
- `attr_double` -> **unsafe** only under ENT_NOQUOTES, else **safe**
- `attr_single` -> **safe** only under ENT_QUOTES, else **unsafe** - the discriminating cell
- `attr_no_quote` -> **unsafe** (no encoder saves an unquoted attribute)
- `script` / `event` -> **unsafe** (HTML-encoding never neutralises a JS context)

### 2. `src/templates/php/filters.xml`
- `func_mysql_real_escape` - `mysql_real_escape_string($x)`, neutral `safe=0 unsafe=0`
- `func_mysqli_real_escape` - `mysqli_real_escape_string($link, $x)`, neutral

Two escapers, same effect, different names - so a held-out-escaper cross-validation
has two groups.

CWE-79 HTML encoders, grouped by quote-flag:
- `func_htmlspecialchars_entquotes`, `func_htmlentities_entquotes` - escape `'` and `"`
- `func_htmlspecialchars_default`, `func_htmlspecialchars_entcompat` - `"` only
- `func_htmlspecialchars_noquotes` - neither quote (only `< > &`)
- `no_encoding` - passthrough, the unsafe baseline

Same quote-flag spread across `htmlspecialchars`/`htmlentities` names - a
held-out-encoder split, as with the SQL escapers.

### 3. `src/templates/php/sinks.xml`
Unquoted (bare-position) SQL constructions, which upstream lacked:
- `concatenation_no_quote` under `select_from`, `select_from_where`,
  `multiple_select`, `join`
- `sprintf_%s_no_quote` under `select_from`

With an escaper these are unsafe (escape doesn't protect a bare numeric position).
The `sprintf_%s_no_quote` pairs with the existing `sprintf_%s_simple_quote` so both
labels exist under the sprintf construction.

CWE-79 output-context sinks (all under `echo`; the context token rides in the
module_description):
- body: `body_text`, `body_concat`, `body_bare`
- attribute: `attr_double_quote(_concat)`, `attr_single_quote(_concat)`, `attr_no_quote`
- JS: `script_string_single`, `script_string_double`, `script_block`, `event_handler`

## How a case gets its label

```
safe  iff  interaction_safety(filter, sink) == True
            OR (interaction_safety == None AND upstream is_safe_selection())
```

Inside a class's escaper/encoder scope the interaction term decides; everything
else is upstream.

## Known limitation

For a class whose only adequacy signal is a single context axis (as with CWE-89's
quote-context), a consumer that already reads that context gains nothing extra from
a model trained here, and ambiguous constructions (e.g. SQL `sprintf`) stay
ambiguous for both labels.

So such a corpus is for pipeline validation and for testing **generalization across
sanitizer identity** - not for demonstrating that a model beats a deterministic
context rule. That needs a feature-visible axis beyond the single context (e.g.
sanitize->de-sanitize bypass chains, or real-app wrapped/framework sanitizers).

CWE-79 adds that second axis: adequacy depends on **both** the output context *and*
the encoder's quote-flag, and the same encoder flips label across contexts (a
single-quoted attribute is safe only under ENT_QUOTES). Context alone no longer
decides the label, so this class exercises the encoder-identity axis CWE-89 lacked.

## Usage

```
python3 src/generator.py            # per upstream flags
# output: TestSuite_<date>/PHP/<flaw_group>/<CWE>/{safe,unsafe}/
```

Case filenames carry the filter token (`F_func_…`) and the construction, and the
`safe/`÷`unsafe/` split carries the label - enough for path-derived labelling and
held-out-sanitizer grouping downstream.

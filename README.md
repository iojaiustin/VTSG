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
clause. **CWE-89 is the first class implemented**; others follow the same pattern.

## What diverges from upstream

### 1. `src/test_case.py` - `interaction_safety(filter, sink)`
A filter×sink override consulted at the top of `is_safe_selection()`, before the
normal disjunction. It keys on **context**, not on exact names, so a new framework
sanitizer recombining the same primitives is classified without a name entry.

CWE-89 (SQL quote-context):
- escaper filter + sink module_description contains `simple_quote` -> **safe**
- escaper filter + module_description contains `no_quote` -> **unsafe**
- otherwise -> `None` (fall through to upstream logic)

`ESCAPERS = {func_mysql_real_escape, func_mysqli_real_escape}`. Encodes the real
rule: `*_real_escape_string` is sound only *inside* a quoted string and injectable
when spliced bare - the context distinction upstream has no term for. A new class
adds its own clause (e.g. an encoder set keyed on body/attribute/script context)
and returns `None` outside its scope.

### 2. `src/templates/php/filters.xml`
- `func_mysql_real_escape` - `mysql_real_escape_string($x)`, neutral `safe=0 unsafe=0`
- `func_mysqli_real_escape` - `mysqli_real_escape_string($link, $x)`, neutral

Two escapers, same effect, different names - so a held-out-escaper cross-validation
has two groups.

### 3. `src/templates/php/sinks.xml`
Unquoted (bare-position) SQL constructions, which upstream lacked:
- `concatenation_no_quote` under `select_from`, `select_from_where`,
  `multiple_select`, `join`
- `sprintf_%s_no_quote` under `select_from`

With an escaper these are unsafe (escape doesn't protect a bare numeric position).
The `sprintf_%s_no_quote` pairs with the existing `sprintf_%s_simple_quote` so both
labels exist under the sprintf construction.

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

## Usage

```
python3 src/generator.py            # per upstream flags
# output: TestSuite_<date>/PHP/<flaw_group>/<CWE>/{safe,unsafe}/
```

Case filenames carry the filter token (`F_func_…`) and the construction, and the
`safe/`÷`unsafe/` split carries the label - enough for path-derived labelling and
held-out-sanitizer grouping downstream.

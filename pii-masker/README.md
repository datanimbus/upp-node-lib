# piiMasker (sub-module of @appveen/upp-node-lib)

PII log masker for Node services. Loads a masking dictionary from MongoDB and wraps logger methods so PII never reaches stdout.

Exposed as the `piiMasker` key on the `@appveen/upp-node-lib` export.

## Install

```json
"@appveen/upp-node-lib": "git+https://bitbucket.org/appveen/upp-node-lib.git#UPP-pii-masker"
```

`mongodb` is a peer dependency — host services already depend on it.

## Usage

```js
const { piiMasker } = require('@appveen/upp-node-lib');

await piiMasker.init({
  url:        process.env.PII_MONGO_URL || process.env.MONGO_URL,
  collection: 'mdm.enums',
  id:         'PII_Data',
  enabled:    process.env.PII_LOG_MASK_ENABLED === 'true',
  maskChar:   process.env.MASK_CHARACTER || 'X'
});

global.logger = piiMasker.masker(global.logger);
```

## API

### `init(options) → Promise<snapshot>`

| option       | type    | required | default | description                                          |
| ------------ | ------- | -------- | ------- | ---------------------------------------------------- |
| `url`        | string  | yes*     | —       | MongoDB connection string                            |
| `collection` | string  | yes*     | —       | Collection holding the dictionary doc                |
| `id`         | string  | yes*     | —       | `_id` of the dictionary doc                          |
| `enabled`    | boolean | no       | `false` | Master switch. When false, `masker` is a no-op       |
| `maskChar`   | string  | no       | `'X'`   | Character used for run masking                       |
| `maxDepth`   | number  | no       | `8`     | Max recursion depth when walking nested objects      |

*Required only when `enabled` is true.

Returns: `{ enabled, fieldCount, patternCount, safeKeyCount, dictionaryLoadedAt, loadErrors }`.

### `masker(logger) → logger`

Wraps `trace`/`debug`/`info`/`warn`/`error`/`fatal`/`mark` methods on the supplied logger. Wraps in place and returns the same logger. Idempotent — safe to call twice.

When `enabled` is false, returns the logger unchanged.

## Dictionary document shape

`init()` reads one doc identified by `{ _id: <options.id> }` from `<options.collection>`. The doc must have an `enumItems` array. Each item declares one of three kinds:

```js
{ kind: 'field',   fieldName: 'email', start: 2, end: 2, mode: 'email' }
{ kind: 'field',   fieldName: 'password', replaceWith: '[REDACTED:SECRET]' }
{ kind: 'pattern', id: 'EMAIL', pattern: '...', flags: 'gi', start: 2, end: 2, mode: 'email', priority: 10 }
{ kind: 'allow',   key: 'dealId' }
```

Unknown `kind` values are ignored.

## Migrating from the in-tree helper

The in-tree `pii-logger.helper.js` exposed `init` (env-driven), `wrap`, `maskValue`, `maskString`, and `_setStateForTests`. This package exposes only `init` and `masker`. Migration:

| Old call                              | New call                                                 |
| ------------------------------------- | -------------------------------------------------------- |
| `piiLogger.init()`                    | `piiMasker.init({ url, collection, id, enabled, maskChar })` |
| `piiLogger.wrap(logger)`              | `piiMasker.masker(logger)`                               |
| `piiLogger.maskValue(...)` / `maskString(...)` | *(removed — inline `masker(logger)` is the only intended use)* |
| `piiLogger._setStateForTests(...)`    | *(removed — tests seed Mongo and call `init`)*           |

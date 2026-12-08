'use strict';

const state = require('./src/state');
const { loadFromMongo, loadFromApi } = require('./src/dictionary');
const { masker } = require('./src/wrap');

/**
 * Initialize the PII masker.
 *
 * Loads the masking dictionary from MongoDB. Must be called before `masker()`
 * has any effect (it is a no-op when `enabled` is false).
 *
 * @param {object}  options
 * @param {string}  options.url         MongoDB connection string. Required.
 * @param {string}  options.collection  Collection holding the dictionary doc. Required.
 * @param {string}  options.id          `_id` of the dictionary doc. Required.
 * @param {boolean} [options.enabled]   Master switch. Default false.
 * @param {string}  [options.maskChar]  Character used for run masking. Default 'X'.
 * @param {number}  [options.maxDepth]  Max recursion depth. Default 8.
 *
 * @returns {Promise<object>} Snapshot of loaded dictionary metadata.
 */
async function init(options) {
	if (!options || typeof options !== 'object') {
		throw new Error('[pii-masker] init: options object is required');
	}

	state.config.enabled  = options.enabled === true;
	state.config.maskChar = options.maskChar || 'X';
	state.config.maxDepth = typeof options.maxDepth === 'number' ? options.maxDepth : 8;
	state.loadErrors = [];

	if (!state.config.enabled) {
		console.warn('[pii-masker] enabled=false — masking inactive.');
		return snapshot();
	}

	let parsed;
	try {
		parsed = await loadFromMongo({
			url:        options.url,
			collection: options.collection,
			id:         options.id
		});
	} catch (error) {
		state.loadErrors.push('connect: ' + error.message);
		disable(error.message);
		throw error;
	}

	state.fieldDict = parsed.fields;
	state.patterns  = parsed.patterns;
	state.safeKeys  = parsed.allow;
	state.loadedAt  = new Date();
	state.loadErrors = parsed.errors || [];

	if (!Object.keys(state.fieldDict).length && !state.patterns.length) {
		disable('dictionary is empty');
		return snapshot();
	}

	console.warn(
		`[pii-masker] dictionary loaded from ${options.collection}.${options.id}: ` +
		`${Object.keys(state.fieldDict).length} fields, ${state.patterns.length} patterns, ${state.safeKeys.size} safe keys, ` +
		`errors: ${state.loadErrors.length}`
	);
	return snapshot();
}

/**
 * Initialize the PII masker from an HTTP API.
 *
 * Same semantics as `init()`, but the dictionary is fetched over HTTP from
 * an endpoint that returns the same `{_id, enumItems[]}` shape as the
 * Mongo `mdm.enums` doc (e.g. mdm's `GET /api/v1/enums/PII_Data`). Avoids
 * giving the host service a direct Mongo connection just for masking.
 *
 * @param {object}  options
 * @param {string}  options.apiUrl     Full URL that GETs the enums doc. Required.
 * @param {object}  [options.headers]  Optional HTTP headers (e.g. Authorization).
 * @param {number}  [options.timeoutMs] Request timeout. Default 10000.
 * @param {boolean} [options.enabled]  Master switch. Default false.
 * @param {string}  [options.maskChar] Character used for run masking. Default 'X'.
 * @param {number}  [options.maxDepth] Max recursion depth. Default 8.
 *
 * @returns {Promise<object>} Snapshot of loaded dictionary metadata.
 */
async function initFromApi(options) {
	if (!options || typeof options !== 'object') {
		throw new Error('[pii-masker] initFromApi: options object is required');
	}

	state.config.enabled  = options.enabled === true;
	state.config.maskChar = options.maskChar || 'X';
	state.config.maxDepth = typeof options.maxDepth === 'number' ? options.maxDepth : 8;
	state.loadErrors = [];

	if (!state.config.enabled) {
		console.warn('[pii-masker] enabled=false — masking inactive.');
		return snapshot();
	}

	let parsed;
	try {
		parsed = await loadFromApi({
			apiUrl:    options.apiUrl,
			headers:   options.headers,
			timeoutMs: options.timeoutMs
		});
	} catch (error) {
		state.loadErrors.push('fetch: ' + error.message);
		disable(error.message);
		throw error;
	}

	state.fieldDict = parsed.fields;
	state.patterns  = parsed.patterns;
	state.safeKeys  = parsed.allow;
	state.loadedAt  = new Date();
	state.loadErrors = parsed.errors || [];

	if (!Object.keys(state.fieldDict).length && !state.patterns.length) {
		disable('dictionary is empty');
		return snapshot();
	}

	console.warn(
		`[pii-masker] dictionary loaded from ${options.apiUrl}: ` +
		`${Object.keys(state.fieldDict).length} fields, ${state.patterns.length} patterns, ${state.safeKeys.size} safe keys, ` +
		`errors: ${state.loadErrors.length}`
	);
	return snapshot();
}

// A failed or empty load turns masking off, so the state says what is really happening.
function disable(reason) {
	state.config.enabled = false;
	console.error(`[pii-masker] ERROR dictionary not loaded, masking is OFF: ${reason}`);
}

function snapshot() {
	return {
		enabled:            state.config.enabled,
		fieldCount:         Object.keys(state.fieldDict).length,
		patternCount:       state.patterns.length,
		safeKeyCount:       state.safeKeys.size,
		dictionaryLoadedAt: state.loadedAt,
		loadErrors:         state.loadErrors.slice()
	};
}

module.exports = { init, initFromApi, masker };

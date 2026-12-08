'use strict';

const util = require('util');
const state = require('./state');

function normalizeKey(key) {
	return String(key).replace(/\s+/g, '').toLowerCase();
}

function applyStartEndMask(rawValue, maskConfig) {
	const value = String(rawValue);
	const keepStart = maskConfig.start || 0;
	const keepEnd   = maskConfig.end || 0;
	if (value.length <= keepStart + keepEnd) return value;
	return value.slice(0, keepStart) +
		state.config.maskChar.repeat(value.length - keepStart - keepEnd) +
		value.slice(value.length - keepEnd);
}

function maskAsEmail(rawValue, maskConfig) {
	const email = String(rawValue);
	const atIndex = email.indexOf('@');
	if (atIndex < 0) return applyStartEndMask(email, maskConfig);
	return applyStartEndMask(email.slice(0, atIndex), maskConfig) +
		'@' +
		applyStartEndMask(email.slice(atIndex + 1), maskConfig);
}

function lookupField(key) {
	return state.fieldDict[normalizeKey(key)] || null;
}

function isPlainObject(value) {
	if (value === null || typeof value !== 'object') return false;
	if (Array.isArray(value)) return false;
	if (Buffer.isBuffer && Buffer.isBuffer(value)) return false;
	if (value instanceof Date || value instanceof RegExp || value instanceof Map || value instanceof Set) return false;
	return true;
}

function looksLikeJson(rawString) {
	if (typeof rawString !== 'string' || rawString.length < 2) return false;
	const firstChar = rawString.trimStart()[0];
	return firstChar === '{' || firstChar === '[';
}

function maskMatchedValue(rawValue, maskConfig, fieldKey) {
	if (maskConfig.replaceWith) return maskConfig.replaceWith;
	if (rawValue == null) return rawValue;
	if (maskConfig.mode === 'email') return maskAsEmail(rawValue, maskConfig);
	const normalizedFieldKey = normalizeKey(fieldKey || '');
	if (!maskConfig.mode &&
			(normalizedFieldKey.includes('email') || normalizedFieldKey === 'mailid' || normalizedFieldKey === 'mail')) {
		return maskAsEmail(rawValue, maskConfig);
	}
	return applyStartEndMask(rawValue, maskConfig);
}

function maskValueRecursive(inputValue, parentKey, depth, visited) {
	if (depth > state.config.maxDepth) return '[MAX_DEPTH]';
	if (inputValue == null) return inputValue;

	if (inputValue instanceof Error) {
		if (visited.has(inputValue)) return '[CIRCULAR]';
		visited.add(inputValue);
		const errorObject = { name: inputValue.name, message: inputValue.message, stack: inputValue.stack };
		for (const fieldName of Object.keys(inputValue)) errorObject[fieldName] = inputValue[fieldName];
		const maskedObject = maskValueRecursive(errorObject, parentKey, depth, visited);
		maskedObject.name = inputValue.name;
		// Return an Error of the same class; toJSON() keeps the old JSON shape.
		const maskedError = Object.create(Object.getPrototypeOf(inputValue));
		for (const [fieldName, fieldValue] of Object.entries(maskedObject)) {
			const enumerable = !['name', 'message', 'stack'].includes(fieldName);
			Object.defineProperty(maskedError, fieldName, { value: fieldValue, enumerable, writable: true, configurable: true });
		}
		Object.defineProperty(maskedError, 'toJSON', { value: () => maskedObject });
		return maskedError;
	}

	if (Array.isArray(inputValue)) {
		if (visited.has(inputValue)) return '[CIRCULAR]';
		visited.add(inputValue);
		return inputValue.map((item) => maskValueRecursive(item, parentKey, depth + 1, visited));
	}

	// ObjectId, mongoose documents: mask their toJSON() form and keep it readable as text.
	if (isPlainObject(inputValue) && inputValue.constructor !== Object && typeof inputValue.toJSON === 'function') {
		if (visited.has(inputValue)) return '[CIRCULAR]';
		visited.add(inputValue);
		const maskedJson = maskValueRecursive(inputValue.toJSON(), parentKey, depth, visited);
		if (maskedJson !== null && typeof maskedJson === 'object') {
			Object.defineProperty(maskedJson, 'toString', { value: () => util.inspect(maskedJson, { breakLength: Infinity }) });
		}
		return maskedJson;
	}

	if (isPlainObject(inputValue)) {
		if (visited.has(inputValue)) return '[CIRCULAR]';
		visited.add(inputValue);
		const maskedObject = {};
		for (const fieldName of Object.keys(inputValue)) {
			const fieldConfig = lookupField(fieldName);
			const fieldValue = inputValue[fieldName];
			if (fieldConfig) {
				if (fieldConfig.replaceWith) {
					maskedObject[fieldName] = fieldConfig.replaceWith;
				} else if (typeof fieldValue === 'string') {
					maskedObject[fieldName] = maskMatchedValue(fieldValue, fieldConfig, fieldName);
				} else if (Array.isArray(fieldValue)) {
					maskedObject[fieldName] = fieldValue.map((item) =>
						typeof item === 'string'
							? maskMatchedValue(item, fieldConfig, fieldName)
							: maskValueRecursive(item, fieldName, depth + 1, visited));
				} else if (isPlainObject(fieldValue)) {
					maskedObject[fieldName] = maskAllStringsIn(fieldValue, fieldConfig, fieldName, depth + 1, visited);
				} else {
					maskedObject[fieldName] = fieldValue;
				}
			} else {
				maskedObject[fieldName] = maskValueRecursive(fieldValue, fieldName, depth + 1, visited);
			}
		}
		return maskedObject;
	}

	if (typeof inputValue === 'string') {
		return layer2Mask(inputValue, parentKey);
	}

	return inputValue;
}

function maskAllStringsIn(inputValue, maskConfig, piiFieldKey, depth, visited) {
	if (depth > state.config.maxDepth) return '[MAX_DEPTH]';
	if (inputValue == null) return inputValue;
	if (typeof inputValue === 'string') return maskMatchedValue(inputValue, maskConfig, piiFieldKey);
	if (Array.isArray(inputValue)) {
		return inputValue.map((item) => maskAllStringsIn(item, maskConfig, piiFieldKey, depth + 1, visited));
	}
	if (isPlainObject(inputValue)) {
		if (visited.has(inputValue)) return '[CIRCULAR]';
		visited.add(inputValue);
		const maskedObject = {};
		for (const fieldName of Object.keys(inputValue)) {
			maskedObject[fieldName] = maskAllStringsIn(inputValue[fieldName], maskConfig, piiFieldKey, depth + 1, visited);
		}
		return maskedObject;
	}
	return inputValue;
}

function layer2Mask(rawString, parentKey) {
	if (parentKey && state.safeKeys.has(normalizeKey(parentKey))) return rawString;

	if (looksLikeJson(rawString)) {
		try {
			const parsed = JSON.parse(rawString);
			const masked = maskValueRecursive(parsed, null, 0, new WeakSet());
			return JSON.stringify(masked);
		} catch (_jsonErr) { // eslint-disable-line no-unused-vars
			// Not JSON; continue with regex.
		}
	}

	let maskedString = rawString;
	for (const patternConfig of state.patterns) {
		try {
			maskedString = maskedString.replace(patternConfig.regex, (match) => {
				if (patternConfig.replaceWith) return patternConfig.replaceWith;
				if (patternConfig.mode === 'email') return maskAsEmail(match, patternConfig);
				if (patternConfig.start || patternConfig.end) return applyStartEndMask(match, patternConfig);
				return state.config.maskChar.repeat(match.length);
			});
		} catch (_regexErr) { // eslint-disable-line no-unused-vars
			// Skip this pattern on regex failure.
		}
	}
	return maskedString;
}

function maskValue(inputValue) {
	if (!state.config.enabled) return inputValue;
	try {
		return maskValueRecursive(inputValue, null, 0, new WeakSet());
	} catch (error) {
		console.warn('[pii-masker] maskValue threw, replacing with sentinel:', error && error.message);
		return '[MASK_ERROR]';
	}
}

module.exports = {
	normalizeKey,
	maskValue
};

'use strict';

const { normalizeKey } = require('./mask');

async function connectMongo(url) {
	let MongoClient;
	try {
		({ MongoClient } = require('mongodb'));
	} catch (error) {
		throw new Error('[pii-masker] `mongodb` driver not installed in host project: ' + error.message);
	}
	const client = new MongoClient(url);
	await client.connect();
	return { db: client.db(), close: async () => client.close() };
}

function parseEnumItems(enumItems) {
	const fields = Object.create(null);
	const patterns = [];
	const allow = new Set();
	const errors = [];

	for (const enumItem of enumItems) {
		if (!enumItem || typeof enumItem !== 'object') continue;
		try {
			switch (enumItem.kind) {
			case 'field':
				if (!enumItem.fieldName) break;
				fields[normalizeKey(enumItem.fieldName)] = {
					start:       enumItem.start || 0,
					end:         enumItem.end || 0,
					mode:        enumItem.mode || null,
					replaceWith: enumItem.replaceWith || null
				};
				break;
			case 'pattern':
				if (enumItem.enabled === false) break;
				if (!enumItem.pattern) break;
				patterns.push({
					id:          enumItem.id || '(unnamed)',
					regex:       new RegExp(enumItem.pattern, enumItem.flags || 'g'),
					start:       enumItem.start || 0,
					end:         enumItem.end || 0,
					mode:        enumItem.mode || null,
					replaceWith: enumItem.replaceWith || null,
					priority:    typeof enumItem.priority === 'number' ? enumItem.priority : 100
				});
				break;
			case 'allow':
				if (enumItem.key) allow.add(normalizeKey(enumItem.key));
				break;
			default:
				// Ignore unknown enum item kinds.
			}
		} catch (error) {
			errors.push(`${enumItem.kind || '?'}/${enumItem.id || enumItem.fieldName || enumItem.key || '?'}: ${error.message}`);
		}
	}

	patterns.sort((leftPattern, rightPattern) => leftPattern.priority - rightPattern.priority);

	return { fields, patterns, allow, errors };
}

async function loadFromMongo({ url, collection, id }) {
	if (!url) throw new Error('[pii-masker] init: `url` is required');
	if (!collection) throw new Error('[pii-masker] init: `collection` is required');
	if (!id) throw new Error('[pii-masker] init: `id` is required');

	const { db, close } = await connectMongo(url);

	let doc;
	const errors = [];
	try {
		doc = await db.collection(collection).findOne({ _id: id });
	} catch (error) {
		errors.push('read: ' + error.message);
		await close();
		return { fields: Object.create(null), patterns: [], allow: new Set(), errors };
	}

	if (!doc || !Array.isArray(doc.enumItems)) {
		console.warn(`[pii-masker] ${collection}.${id} not found or has no enumItems — masking dictionary will be empty.`);
		await close();
		return { fields: Object.create(null), patterns: [], allow: new Set(), errors };
	}

	const parsed = parseEnumItems(doc.enumItems);
	await close();
	return parsed;
}

module.exports = { loadFromMongo };

// Provenance check for the `link` shape. The only local capture,
// test/fixtures/chrome147-peet.json, is a cross-site link navigation; building that request
// must reproduce the captured HEADERS names and values exactly. Other shapes are pinned by
// order/value assertions in the unit suite because no local capture exists for them.

import * as fs from 'node:fs'
import * as path from 'node:path'

import { expect, it } from 'vitest'

import { buildH2Headers } from '../../lib/headers.ts'
import chrome from '../../lib/profiles/chrome147-mac.ts'

it('link shape matches the captured cross-site navigation', () => {
	const fixture = JSON.parse(
		fs.readFileSync(path.join(import.meta.dirname, '../fixtures/chrome147-peet.json'), 'utf8')
	)
	const captured: string[] = fixture.http2.sent_frames.find(
		(f: { frame_type: string }) => f.frame_type === 'HEADERS'
	).headers
	const expected: Record<string, string> = {}
	for (const line of captured) {
		const m = line.match(/^(:?[^:]+): (.*)$/)!
		expected[m[1]] = m[2]
	}

	const headers = buildH2Headers({
		method: 'GET',
		host: 'tls.peet.ws',
		path: '/api/all',
		userHeaders: {
			Referer: 'https://www.reddit.com/',
			'Sec-Fetch-Site': 'cross-site',
			'Sec-Fetch-User': '?1'
		},
		profile: chrome,
		kind: 'link'
	})

	expect(Object.keys(headers)).toStrictEqual(Object.keys(expected))
	expect(headers).toStrictEqual(expected)
})

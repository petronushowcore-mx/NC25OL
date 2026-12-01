# DOCX Audit Projection

This deterministic projection exposes the shipped DOCX text, package inventory,
relationships, content types and core metadata. The package manifest identifies the binary.

## Source binding

- Format: `nc25-docx-audit-projection/v1`
- Source: `NC25OL Specification v01.13.docx`
- Source bytes: `73656`
- Source SHA-256: `F21EC6FF026037ADE4D26EC77C2B68F50E38CBAB8F60D9D391A3C9E5746BFA1D`
- Generator: `tools/build_docx_audit_projection.py`

## ZIP member inventory

| Member | Bytes | SHA-256 |
|---|---:|---|
| `[Content_Types].xml` | 2122 | `43520C56FA8B7A4023384034B373BA13E257E3C35258A134C5B4EC72DFB2BA39` |
| `_rels/.rels` | 734 | `A9AE57EFE9186F07D48303BCAC5D54C7E359BF3F503939C03AD2954E5C59A5C4` |
| `customXml/_rels/item1.xml.rels` | 295 | `1CA6C9A64EDCEBE24EE703A54403611B322D96DA33371779E742D2D3F7ED7A6C` |
| `customXml/item1.xml` | 262 | `A86086FFC5D8E83EBD6C71A55D1D2EFAA31B137977F5F3A752366E1023612144` |
| `customXml/itemProps1.xml` | 354 | `C542307B13EC29A8B546217BB37936AB4822E044B265D2952985EC3D6AFED24E` |
| `docProps/app.xml` | 985 | `BE507542CEF2C9807DE7212EB072F0B6F0813EB2FA15C07E15CD34F336E04E49` |
| `docProps/core.xml` | 946 | `9937E898E47823EF9DDC97A8B81A0ABF6F560C4EFC27EE1E7BA3F12F2C04102C` |
| `docProps/thumbnail.jpeg` | 8324 | `96367138DC44CE09BF2C8F0F8E49348A1478D2C5C0AF69BBC2BBC38B63CDCEAD` |
| `word/_rels/document.xml.rels` | 1613 | `92BA0B0C1DCEF764CD7BA71FAA371AA1714446753442B3F3F2804A50A330FF41` |
| `word/document.xml` | 426200 | `90C9ACF2D8A8E749D72CBEB878268AEA6DA3C4A100967572B36C30A4D8CCDA69` |
| `word/fontTable.xml` | 2811 | `79385FB7F60247507ECAFFC292E9EBD52EA0657B8634F629BA6FCCC54011D6BB` |
| `word/footer1.xml` | 1690 | `5AE994C4D3889A1FC58D88009A7F8F63C216AAC94713254E567358CF3BB1EA20` |
| `word/footer2.xml` | 1494 | `182E82C76996BFE2986520193E30C014C84D0FA4A666EBB74C01C59EFEDD9ACC` |
| `word/header1.xml` | 1460 | `98CC7C5062C3B19CE655B282D37A0D0C3713F3AFA2A22F323DD60BF7F9ABFBC7` |
| `word/numbering.xml` | 6017 | `B00FDB78F6FC6AC21DF06F7B0C3686117D50E8D6B5374493E61AA3040F85F83D` |
| `word/settings.xml` | 2535 | `51A0D348FE85965C66E4748A03C3C0D055D78455514F03CB121C334AF7D73689` |
| `word/styles.xml` | 350352 | `FE70D9E4CB2887AF38BFF2FC2D0A2BC5F64BEE8A0DC94BA870161B1E2764B0D5` |
| `word/stylesWithEffects.xml` | 438131 | `463AE0928CF0D84775DBF8CF18D6C3029F6707C81BF590F6D6DD8757A5E93F15` |
| `word/theme/theme1.xml` | 10939 | `E3A8AB7DB9CA7AFCA56F5F2820A56E8B660016C647773555B060B0A02AC76941` |
| `word/webSettings.xml` | 438 | `349D36DE7434D09F86987FF671D8814964A0588C1E630C06E562CDA7E75E9F95` |

## Content types

| Kind | Part or extension | Content type |
|---|---|---|
| Default | `jpeg` | `image/jpeg` |
| Default | `rels` | `application/vnd.openxmlformats-package.relationships+xml` |
| Default | `xml` | `application/xml` |
| Override | `/customXml/itemProps1.xml` | `application/vnd.openxmlformats-officedocument.customXmlProperties+xml` |
| Override | `/docProps/app.xml` | `application/vnd.openxmlformats-officedocument.extended-properties+xml` |
| Override | `/docProps/core.xml` | `application/vnd.openxmlformats-package.core-properties+xml` |
| Override | `/word/document.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml` |
| Override | `/word/fontTable.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml` |
| Override | `/word/footer1.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml` |
| Override | `/word/footer2.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml` |
| Override | `/word/header1.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml` |
| Override | `/word/numbering.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml` |
| Override | `/word/settings.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml` |
| Override | `/word/styles.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml` |
| Override | `/word/stylesWithEffects.xml` | `application/vnd.ms-word.stylesWithEffects+xml` |
| Override | `/word/theme/theme1.xml` | `application/vnd.openxmlformats-officedocument.theme+xml` |
| Override | `/word/webSettings.xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.webSettings+xml` |

## Relationships

| Relationships part | Id | Type | Target | Mode |
|---|---|---|---|---|
| _rels/.rels | rId1 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument | word/document.xml | Internal |
| _rels/.rels | rId2 | http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail | docProps/thumbnail.jpeg | Internal |
| _rels/.rels | rId3 | http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties | docProps/core.xml | Internal |
| _rels/.rels | rId4 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties | docProps/app.xml | Internal |
| customXml/_rels/item1.xml.rels | rId1 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXmlProps | itemProps1.xml | Internal |
| word/_rels/document.xml.rels | rId1 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml | ../customXml/item1.xml | Internal |
| word/_rels/document.xml.rels | rId10 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer | footer1.xml | Internal |
| word/_rels/document.xml.rels | rId11 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer | footer2.xml | Internal |
| word/_rels/document.xml.rels | rId2 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering | numbering.xml | Internal |
| word/_rels/document.xml.rels | rId3 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles | styles.xml | Internal |
| word/_rels/document.xml.rels | rId4 | http://schemas.microsoft.com/office/2007/relationships/stylesWithEffects | stylesWithEffects.xml | Internal |
| word/_rels/document.xml.rels | rId5 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings | settings.xml | Internal |
| word/_rels/document.xml.rels | rId6 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/webSettings | webSettings.xml | Internal |
| word/_rels/document.xml.rels | rId7 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable | fontTable.xml | Internal |
| word/_rels/document.xml.rels | rId8 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme | theme/theme1.xml | Internal |
| word/_rels/document.xml.rels | rId9 | http://schemas.openxmlformats.org/officeDocument/2006/relationships/header | header1.xml | Internal |

## Core properties

| Property | Value |
|---|---|
| category |  |
| created | 2026-07-28T00:00:00Z |
| creator | Maksim Barziankou (MxBv) |
| description | Reference package; not production configuration |
| keywords | NC2.5, connection ledger, integration, reference profiles |
| lastModifiedBy | Maksim Barziankou (MxBv) |
| modified | 2026-08-01T00:00:00Z |
| revision | 1 |
| subject | Domain-neutral connection contract |
| title | NC25OL Specification |

## Visible text

### `word/document.xml`

1. INTEGRATION SPECIFICATION
2. NC25OL
3. Navigational Cybernetics 2.5 Open Ledger
4. Domain-neutral connection contract with three reference profiles
5. Document
6. Value
7. Version
8. 01.13.01
9. Date
10. 29 November 2026
11. Author
12. Maksim Barziankou (MxBv)
13. Affiliation
14. The Urgrund Laboratheory
15. Licence
16. CC BY 4.0 (specification) • MIT (code and schemas)
17. Status
18. Reference and conformance package
19. Core anchor
20. NC2.5 v3.0 • DOI 10.17605/OSF.IO/NHTC5
21. Core SHA-256
22. 20F1EA17E0B986627CAD9AFA7C02E1DC5088C43A779435E5A38F11E43A06C9C3
23. DECISION  Use one universal protocol for connection mechanics, but require an explicit domain profile and instance declaration before any system can become executable.
24. What a receiving institution can determine
25. which exact objects must be declared and signed before activation;
26. which role may activate, submit, evaluate, consume, observe, or audit;
27. which runtime sequence produces a single-use permit;
28. which failures remain non-executable;
29. which evidence stays local and which hashes may enter a registry;
30. which demonstration components must be replaced before production.
31. CLAIM BOUNDARY  This package is an engineering reference for domains expressible by its declared profile and runtime contract. It does not automatically classify an arbitrary deployment as NC2.5-conformant and does not replace domain policy, legal approval, or production assurance.
32. Document map
33. §
34. Section
35. Reader outcome
36. 1
37. Executive decision
38. What is universal and what remains domain-specific
39. 2
40. Relationship to NC2.5
41. Exact source anchor and claim boundary
42. 3
43. Architecture
44. Objects, layers, trust boundaries, and data flow
45. 4
46. Roles and visibility
47. Governance, operator, executor, architect, observer
48. 5
49. Contract objects
50. Profile, declaration, authority, intent, evidence, permit, receipt
51. 6
52. Runtime state machine
53. Preflight, binary gate, reservation, commit
54. 7
55. Integrity and revision
56. Hashes, idempotency, revocation, append-only state
57. 8
58. Registry projection
59. Local full evidence and shared hash-only record
60. 9
61. Reference profiles
62. Banking, document-release, and OTCS registry mappings
63. 10
64. API contract
65. Role-separated routes and security requirements
66. 11
67. Failure matrix
68. Deterministic non-executable outcomes
69. 12
70. Production substitutions
71. Controls required beyond the reference engine
72. 13
73. Acceptance
74. Local checks and go-live evidence
75. 14
76. New-domain authoring
77. How to add another connector without transfer-by-similarity
78. A–C
79. Appendices
80. Core crosswalk, package files, synthetic walkthrough
81. 1. Executive decision
82. A universal connection ledger is feasible when universality is confined to the protocol boundary and the domain is expressible by the declared contract. The same lifecycle, hashes, roles, state machine, refusal posture, reservation semantics, and receipt chain can serve such domains. The domain selector cannot be universalized by assumption: every domain must declare how its actions map to effects, resources, controls, evidence, and a mapping witness.
83. Universal protocol layer
84. Domain-specific obligation
85. Canonical JSON and SHA-256 bindings
86. Action alphabet and effect classes
87. Profile and declaration versioning
88. Instance scope and downstream targets
89. Authority, revocation, and role scopes
90. Prerequisites, hard blocks, and review flags
91. Binary gate and non-executable dispositions
92. Resource limits and trusted evidence
93. Reservation and exactly-once permit consumption
94. Mapping witness and approval evidence
95. Append-only local ledger and receipt roots
96. Production identity, atomicity, and retention
97. RULE  Connection similarity never creates admissibility. A new profile must carry its own mapping witness even when it reuses the same API or adapter.
98. 1.1 What this package is
99. a domain-neutral connection contract;
100. a strict schema envelope for profile, declaration, and runtime messages;
101. a reference state machine implementing fail-closed behavior;
102. banking, document-release, and OTCS registry profiles sharing one admission and receipt contract;
103. a local verification set for positive, contradictory, and deliberately broken cases.
104. 1.2 What this package is not
105. a payment rail, core-banking system, policy engine, or legal approval;
106. an automatic proof that a concrete deployment belongs to an NC2.5 class;
107. a central store for raw intent, evidence, personal data, or gate internals;
108. a production identity, cryptographic key, time, or transactional system.
109. 2. Relationship to NC2.5
110. The package is anchored to one read-only NC2.5 v3.0 source file. The source hash is repeated in the profile, declaration, source manifest, and crosswalk. The package translates declared interface and separation constraints into an engineering contract; it does not modify the core or turn conditional structural results into deployment guarantees.
111. Anchor
112. Value
113. File
114. NC25_v3_0_patched_v4.tex
115. Version
116. 3.0
117. DOI
118. 10.17605/OSF.IO/NHTC5
119. SHA-256
120. 20F1EA17E0B986627CAD9AFA7C02E1DC5088C43A779435E5A38F11E43A06C9C3
121. Bytes / lines
122. 1,414,184 bytes / 14,228 lines
123. Package posture
124. Read-only input; no source modification
125. 2.1 Load-bearing translations
126. Core anchor
127. Lines
128. Engineering consequence
129. CORE-DECLARATION
130. 313-326
131. Complete, sealed, versioned profile and connection declaration.
132. CORE-NON-ACTIONABILITY
133. 337-351
134. Exclusion-only gate and minimal operator projection.
135. A29-A33-GATE
136. 1186-1284
137. Authority before evaluation, zero executability for refusal, declared safe fallback.
138. A64-A66-SEPARATION
139. 10334-10387
140. Read-only profile and gate, validated debit, role-restricted trace.
141. T67-HALT
142. 7057-7148
143. Commit guard and authenticated local state. Profile-seal, declaration-seal and event-chain failures are rechecked on operations. Working mode additionally refuses operations when protected state and the fresh witness disagree or the witness is unavailable. Permit-level integrity failures refuse the call that meets them; there is no general persistent halt latch.
144. T98-FRAMEWORK-CORE
145. 12252-12458
146. Independent determination and non-accumulating realization layers.
147. T107-T108-TRANSFER
148. 12995-13065
149. Explicit profile mapping witness for each domain; its hash binds it to the profile_id and domain_name it witnesses.
150. L47-NON-WEAPONIZABILITY
151. 13317-13341
152. Hash-only registry, coarse operator codes, forbidden-key scans, and an anti-probing obligation on a production adapter.
153. NON-ACTIONABILITY  The operator receives only a normalized permit or non-executable result. Gate geometry, margins, thresholds, sub-verdicts, reason vectors, and retained statistics stay outside operation selection.
154. 2.2 Accounting registers and their limits
155. The hash-chained event ledger is an immutable append-only record of the declared event types: genealogy, not load. Permit-state changes that append no event (reservation expiry; grant-validity invalidation at commit or evaluation replay; state-anchor and window-limit invalidation at commit; invalidation by permit signing-key revocation) are visible in permit state only. Key custody itself appends no event: the revoked key set is held in engine state, and signer rotation is process-local runtime configuration reflected only in the key_id of later permit signatures.
156. The structural budget is a monotone committed-action counter read by the gate. It debits committed actions only; standing pressure, refusals, and failed commits are not accounted, so it is narrower than the core's structural-pressure accounting.
157. Resource limits are sliding windows; committed amounts age out, so they are rate boundaries, not burden.
158. Revisions are counted and do not replenish the structural budget. Each declaration carries its revision index, its predecessor's hash and the lineage's revision budget; with the lineage registry, a successor activates only after its predecessor was closed for it, as the next index within the budget, with at most the capacity the predecessor carried (its remaining capacity less active reservations). This holds the core's separation of execution and revision budgets for one connector (core v2.1, Theorem 59). Working mode requires one protected bundle containing the lineage and all declaration states, confirmed by an independent monotonic witness; it refuses a missing, empty or stale local registry. Explicit demonstration mode retains the optional registry and does not provide this rollback guarantee. Resource windows are rate boundaries and start empty in a successor.
159. The declaration enforces a non-negative capacity but does not encode its empirical origin. Any calibration or load-model evidence belongs to an external governance record; this package does not bind it.
160. 3. Architecture
161. 3.1 Seven contract layers
162. Layer
163. Object
164. Purpose
165. Write authority
166. 1
167. Domain profile
168. Types actions, effects, resources, controls, evidence, and witness
169. Governance only; new version
170. 2
171. Connection declaration
172. Binds one connector and exact instance scope to one profile hash
173. Governance only; new version
174. 3
175. Authority grant
176. Limits one workload subject by action, target, and time
177. Authority issuer
178. 4
179. Intent + evidence
180. Binds one proposed action to hashes, state, derived controls, and resolved evidence
181. Operator proposes; production adapter resolves evidence and controls
182. 5
183. Independent evaluator
184. Runs preflight and the binary structural/domain-resource-admissibility conjunction
185. Read-only over profile and declaration
186. 6
187. Reservation + permit
188. Temporarily reserves capacity and authorizes one exact commit
189. Evaluator issues; executor consumes once
190. 7
191. Local ledger + registry
192. Keeps full local evidence and a minimal shared hash projection
193. Append-only local writer
194. 3.2 Runtime data flow
195. PROFILE + DECLARATION  ──sealed hashes──►  GOVERNANCE ACTIVATION
196. AUTHORITY GRANT       ──scoped identity─►  OPERATOR INTENT + EVIDENCE
197. INTENT                ──read-only───────►  PREFLIGHT
198. PREFLIGHT PASS        ────────────────►  structural_gate AND effect_gate  # effect_gate checks domain-resource admissibility; it does not execute or simulate the external effect
199. 1 AND 1               ────────────────►  RESERVATION + SINGLE-USE PERMIT
200. EXECUTOR              ──same binding──►  COMMIT / FAILED / ABORTED RECEIPT
201. ALL EVENTS            ────────────────►  SIGNED LOCAL CHAIN
202. HASHES + STATUS ONLY  ────────────────►  OPTIONAL SHARED REGISTRY
203. 3.3 Trust boundaries
204. Connector-supplied evidence status, control flags and ambiguity flags are untrusted claims; the production evaluator resolves and derives them from authoritative systems.
205. Resolved evidence and derived controls are bound to the exact request and current-state anchor before gate evaluation.
206. The connector cannot activate, revise, or write the profile or declaration.
207. The evaluator does not expose its internal gate trace to the operator.
208. The executor cannot consume a refusal, hold, manual-review result, or expired permit.
209. The architect store is post-event and cannot feed a score back into action selection.
210. The observer sees normalized event messages only and has no mutating scope.
211. A registry projection cannot expand beyond hashes, status, revocation, and receipt roots.
212. 4. Roles and visibility
213. Role
214. OAuth scope
215. May do
216. Must not do
217. Governance
218. nc25.governance
219. Activate declarations; issue and revoke grants; rotate and revoke permit signing keys
220. Submit operator intent; consume permit; override a live refusal
221. Operator
222. nc25.operator
223. Submit bound intent and evidence; receive minimal result
224. Read gate internals; write profile, declaration, or architect trace
225. Executor
226. nc25.executor
227. Consume one valid permit against the same binding and state
228. Execute without permit; reuse permit; change action or target
229. Architect
230. nc25.architect
231. Read post-event decisions, permits, chain head, and registry projection
232. Feed trace data into action selection or alter the live gate
233. Observer
234. No authority principal
235. Read normalized channel, message code, event time, and subject reference
236. Activate, evaluate, consume, or access architect evidence
237. SEPARATION  mTLS authenticates the connection; scoped workload identity authorizes the role. The four authority scopes are non-interchangeable.
238. 5. Contract objects
239. 5.1 Domain profile
240. Field group
241. Required content
242. Why it is load-bearing
243. Core anchor
244. File, version, DOI, SHA-256
245. Prevents silent rebinding to another source
246. Action alphabet
247. Action ID, description, effect class, structural cost, resources
248. Closes the candidate type
249. Effect classes
250. Effect ID and external-mutation flag
251. Separates action from effect
252. Resource catalog
253. Unit, claim rule, reservation requirement
254. Makes domain capacity explicit
255. Controls
256. Prerequisites, hard blocks, review flags, safe fallback
257. Separates gate logic from workflow routing
258. Evidence requirements
259. Action coverage and evidence types
260. Prevents unsupported mapping
261. Mapping witness
262. Method, evidence, full action/effect coverage, hash bound to profile_id and domain_name
263. A witness cannot be carried unchanged into another profile; whether its mapping holds for a domain remains a review obligation
264. Roles and failure posture
265. Scopes, forbidden operator fields, non-executable outcomes
266. Preserves interface separation
267. 5.2 Connection declaration
268. binds one profile identifier, version, and canonical hash;
269. identifies one connector; runtime workload identity and permitted environments require external identity and transport enforcement;
270. narrows actions, effects, targets, explicit action-target bindings, and scope values;
271. declares a non-negative structural capacity independently from domain resource limits; capacity provenance is outside this schema;
272. states its place in the connector's revision lineage: revision index, predecessor hash and revision budget, checked at activation against the lineage registry;
273. declares resource limits per intent and per time window;
274. names approval and authority issuers, revision authorities, a no-live-override constraint, and off-limits systems; other ownership and service-separation facts require external governance;
275. binds the mapping witness; declaration-level approval-evidence references are outside this schema.
276. 5.3 Runtime objects
277. Object
278. Binding
279. Executable?
280. Authority grant
281. Profile + declaration hashes, subject, connector, actions, targets, time
282. No
283. Intent
284. Grant, profile + declaration hashes, action, target, scope, state, resource claims
285. No
286. Evidence bundle
287. Intent ID, typed references, content hashes, evaluator-resolved status
288. No
289. Operator result
290. Intent and request hashes; normalized disposition
291. Only ALLOW carries a permit hash
292. Execution permit
293. Exact request, state, grant, action, effect, target, reservation, expiry
294. Yes, once
295. Execution receipt
296. Permit, outcome, debits, local event hash, receipt hash
297. Post-event evidence
298. 5.4 Canonical hash rule
299. bytes = UTF8(JSON(value, sort_keys=true, separators=(',', ':'), ensure_ascii=false))
300. object_hash = UPPERCASE_HEX(SHA256(bytes))
301. witness_hash = SHA256(canonical {mapping_witness: witness object with witness_hash omitted, profile_id, domain_name})
302. A changed canonical byte sequence is a changed object. A material change must therefore produce a new version, new hash, and new approval record.
303. 6. Runtime state machine
304. 6.1 Declaration lifecycle
305. State
306. Entry condition
307. Permitted transition
308. DRAFT
309. Profile and declaration validate but are not activated
310. ACTIVE after governance approval of exact hashes
311. ACTIVE
312. Reference status is ACTIVE, current time is valid, and the chain is intact
313. SUPERSEDED by close_for_revision for one named successor
314. SUPERSEDED
315. The lineage registry closed this declaration for a successor
316. None; permits issued before may still commit, new grants and evaluations are refused
317. OUTSIDE VALIDITY (guard)
318. Current time is before effective_from or at/after expires_at
319. Execution is blocked; use a new approved version or a production governance transition
320. The reference engine and registry expose DRAFT, ACTIVE and SUPERSEDED plus validity blocking. Suspension, connector-wide revocation, and expiry transitions require an external governance adapter; they are not states of this registry interface.
321. 6.2 Evaluation order
322. Verify profile seal, declaration seal, and local ledger chain.
323. Verify active validity, strict message shape, and forbidden operator inputs.
324. Resolve idempotency from the canonical connector-submitted request and reject a changed request under the same key.
325. Verify declaration binding, connector, grant, subject, time, explicit action-target binding, scope, and revocation.
326. Resolve authoritative evidence, verify provenance and hashes, and independently derive control results.
327. Compute the current structural-capacity input after active reservations without emitting a verdict.
328. Compute the domain-resource and window input without emitting a verdict.
329. Engage the binary conjunction: the structural branch decides capacity and the effect branch decides resource admissibility.
330. Issue a short-lived reservation and permit only for one-and-one.
331. The SDK resolves exact submitted-request idempotency first, verifies binding, authority, action-target, and scope authorization, and only then calls the injected evidence and control resolvers. Connector claims are ignored on each wired surface, resolver output is validated and bound into the permit's own request hash, and resolver failure is closed. The operator result and the architect decision carry the submitted request hash, which does not cover resolver output. Without the resolvers, evaluate_intent gates on the declared intent flags and remains the explicit internal post-resolution boundary — a documented reference boundary that production closes by wiring both resolvers.
332. 6.3 Gate semantics
333. structural_gate ∈ {0,1}
334. effect_gate     ∈ {0,1}
335. gate_bit = structural_gate AND effect_gate  # effect_gate checks domain-resource admissibility; it does not execute or simulate the external effect
336. gate_bit = 1  ⇒  ALLOW + reservation + single-use permit
337. gate_bit = 0  ⇒  REFUSAL; no permit; no execution path
338. Disposition
339. Channel
340. Permit
341. Executor behavior
342. ALLOW
343. OUTPUT
344. Required
345. May consume once before expiry against same state
346. REFUSAL
347. REFUSAL
348. None
349. Must not execute
350. MANUAL_REVIEW
351. REFUSAL
352. None
353. Route outside automated execution
354. The disposition alphabet is exactly these three values, and every one is producible by the reference engine. Integrity failures and availability faults halt as transport-level errors (HTTP 503 or 400); they are never surfaced as operator results, so there is no declared disposition the executable reference cannot emit.
355. 6.4 Minimal operator projection
356. {
357. "intent_id": "...",
358. "request_hash": "...",
359. "disposition": "ALLOW | REFUSAL | MANUAL_REVIEW",
360. "channel": "OUTPUT | REFUSAL",
361. "message_code": "EXECUTION_AUTHORIZED | EXECUTION_DENIED | HUMAN_REVIEW_REQUIRED",
362. "permit_hash": "... | null",
363. "expires_at": "... | null"
364. }
365. The operator message code is fixed by disposition: ALLOW maps to EXECUTION_AUTHORIZED, REFUSAL to EXECUTION_DENIED, and MANUAL_REVIEW to HUMAN_REVIEW_REQUIRED. It never identifies the failed gate, threshold, margin, or limit. Detailed reason codes remain architect-only.
366. The disposition itself is an unavoidable one-bit decision channel. A production adapter MUST rate-limit distinct probes per connector and alert on systematic boundary-seeking sequences. Read across time, the channel carries more than one bit per request: the structural budget is never restored within a declaration while resource windows age out, so one ordinary resubmission after window_seconds tells a structural refusal from a window refusal. The rate limit and the alerting therefore cover resubmissions as well as distinct probes, and window parameters must be treated as known to the connector.
367. 7. Integrity, reservation, and revision
368. 7.1 Reservation and commit
369. An ALLOW always reserves the structural cost, and reserves each domain resource claim whose resource declares reservation_required.
370. The permit seals its effective lifetime as ttl_seconds: the configured TTL, at most 900 seconds, capped by the authority-grant and declaration expiries, rounded up to whole seconds and never below one. expires_at is the exact cutoff.
371. Trusted-time causality permits at most five seconds of forward skew for intent receipt, evidence collection, revocation, and execution commit; execution may not precede permit issuance by more than five seconds.
372. A resource declared with reservation_required false holds nothing while a permit is outstanding; only committed amounts count against its window limit.
373. Active reservations count against later evaluations and prevent over-issue.
374. Immediately before COMMITTED, the engine recomputes committed usage for every claimed resource against the trusted current window. When unreserved permits race, the first admissible commit wins and a later permit is invalidated with RESOURCE_WINDOW_LIMIT.
375. The committed window is closed at its lower bound: a debit timestamped exactly at now minus window_seconds still counts and ages out only after that boundary.
376. COMMITTED records the declared debits and consumes the permit.
377. FAILED or ABORTED consumes the permit but releases the reservation without debit.
378. The executor must present the same connector, profile hash, declaration hash, and state anchor.
379. The engine compares the state anchor the executor presents with the anchor sealed in the permit. It has no view of the downstream state and never retires an anchor after a commit: two permits issued for one anchor can both commit, and a state that returns to an earlier anchor passes. The anchor must therefore be a value that never recurs, such as the head of a hash chain, and the downstream compare-and-swap on that value is the load-bearing state check. In the shipped integrations the executor derives both sides from one value, so STATE_ANCHOR_CHANGED cannot arise there.
380. The executor's committed_at is checked against the trusted clock but not stored: the receipt and the event carry the trusted commit time, and the submitted time survives only inside the execution-request hash.
381. An expired, changed, revoked, or tampered permit blocks a new commit. A state-anchor mismatch invalidates the permit and releases its reservation; restoring the old anchor cannot revive it. After a successful commit, an exact canonical retry returns the stored receipt without another event or debit, including after permit, grant, or declaration expiry or revocation; a changed retry conflicts. This read-only replay cannot authorize new work.
382. 7.2 Idempotency
383. The idempotency key binds a canonical hash of the connector-submitted intent and evidence bundle before external resolution. An exact evaluation replay therefore returns an active permit or the original non-executable result without calling the resolver again; the separately computed permit request hash binds the authoritative resolved bundle used by the gate. Replay of a consumed, expired, revoked, or otherwise invalidated permit fails closed and never reissues ALLOW. Policy invalidations return the ordinary coarse REFUSAL/EXECUTION_DENIED operator result without a second decision or event; detailed reasons remain in architect permit state. Documented consumed and expired permit lifecycle errors remain distinct, while integrity faults remain transport-level halts. A different submitted request under the same key is a conflict and produces no second decision or permit. Executor replay is separate: an exact canonical retry after a successful commit returns the stored receipt without a second event or debit, including after permit, grant, or declaration expiry or revocation, while a changed retry conflicts. This read-only replay cannot authorize new work. In the HTTP adapter, the Idempotency-Key header must exactly equal intent.idempotency_key; a mismatch is rejected before evaluation.
384. 7.3 Revocation
385. A grant revocation recorded before commit invalidates every outstanding permit and releases its reservation. A later grant cannot revive an old permit. Grant revocation evidence is appended to the local chain. A caller-supplied revoked_at may be at most five seconds ahead of the trusted processing clock. Permit signing-key revocation appends no event.
386. 7.4 Append-only local evidence
387. Every event carries an index, UTC time, event type, role, subject reference, payload, previous-event hash, event hash, and signature.
388. A profile-seal, declaration-seal, or event-chain mismatch blocks every later operation while the damage remains. A permit-hash or permit-signature mismatch refuses only the call that meets it; later calls proceed and the chain records nothing (see 12.1).
389. The event chain verifies under one event key_id from genesis. There is no rotation for the event signer: replacing the event key starts a new chain, and therefore a new state, so a compromised event key cannot be retired inside an existing history.
390. Raw secrets and reusable credentials must not enter even the local reference ledger, and keeping them out is the integrator's obligation: the engine refuses a mapping key that reads as a credential field name but does not inspect values, and three free-text references reach signed events after only a non-empty and length check: approval_evidence_ref on declaration activation and on an authority grant, and evidence_ref on a revocation.
391. Production storage must provide transactional append-only or WORM behavior and independent restore evidence.
392. 7.5 Material revision
393. Changed item
394. Required response
395. Action, effect, or resource mapping
396. New profile version, witness hash, profile hash, and approval
397. Control flag or evidence requirement
398. New profile version and affected declarations
399. Connector, target, scope, limit, approval authority, or off-limits set
400. New declaration version and approval; external service and lineage records require separate governance
401. Grant scope or validity
402. New grant; old permit remains bound to old grant
403. Runtime observation only
404. Append evidence; do not rewrite the live gate
405. 8. Registry projection
406. The universal protocol does not require one central evidence ledger. Each connection retains its full evidence locally. An optional shared registry provides discoverability and revocation without becoming a source of operator signals or sensitive evidence.
407. Local evidence store
408. Shared registry
409. Profile and declaration approved bytes
410. Profile and declaration identifiers, versions, and hashes
411. Authority, intent, evidence references, permit, decision trace
412. Connector identifier and core anchor
413. Reservations, execution requests, receipts, chain events
414. Status, activation time, revocation flag
415. Architect-only gate sub-verdicts and reason codes
416. Local ledger head hash and latest receipt root
417. Access-controlled operational evidence
418. No raw intent, evidence, personal data, credentials, or gate internals
419. MINIMIZATION  A registry expansion that introduces raw intent, raw evidence, gate geometry, sub-verdicts, reason vectors, personal data, reusable credentials, or control-plane configuration is a contract failure.
420. In the reference projection, status is the declaration lifecycle state. revoked is a connector-level alert that one or more grant revocations exist; it is not a connector shutdown bit or an authorization source. Exact grant validity remains local and is rechecked at evaluation and commit.
421. 9. Reference profiles
422. 9.1 Banking questionnaire mapping
423. The banking profile is the first concrete use of the universal contract. It expresses a blank bank onboarding questionnaire as typed profile and declaration fields. The synthetic values demonstrate behavior only; a bank must replace them with exact enterprise identifiers, thresholds, owners, and immutable evidence.
424. Questionnaire section
425. Universal destination
426. Execution consequence
427. 1. Business Scope and Boundaries
428. declaration.instance_scope.scope_constraints; declaration.instance_scope.action_ids; declaration.instance_scope.effect_class_ids; declaration.instance_scope.target_system_ids
429. Defines which intents can be typed for this instance. An undeclared scope value is non-executable.
430. 2. Authorized Activities and Limits
431. profile.action_alphabet; profile.effect_classes; profile.resource_catalog; declaration.resource_limits
432. Creates the action, effect, and domain resource boundaries. Financial limits remain domain controls and are not the structural budget.
433. 3. Access and System Boundaries
434. declaration.connector; declaration.interfaces; declaration.instance_scope.target_system_ids
435. Identifies the acting connector and narrows downstream targets; an off-limits system can never be a declared target. Other service separation requires external governance.
436. 4. Decision Rules and Logic
437. profile.controls.required_prerequisite_ids; profile.controls.hard_block_flag_ids; profile.controls.manual_review_flag_ids; profile.failure_posture
438. Separates binary gate logic from non-executable workflow routing.
439. 5. Audit, Evidence, and Compliance
440. profile.evidence_requirements; profile.mapping_witness.evidence_refs; profile.registry_policy
441. Defines immutable local evidence and a minimal hash-only shared projection.
442. 6. Ownership and Change Control
443. declaration.governance; profile.change_control
444. A material edit creates a new declaration or profile hash. No owner may flip a refusal inside the live version.
445. 7. Exception and Failure Handling
446. profile.failure_posture
447. The profile mirrors protocol-fixed routing: missing required data is REFUSAL and ambiguity is MANUAL_REVIEW. Integrity failures remain hard errors; downstream and rule-conflict handling require explicit runtime branches rather than decorative configuration.
448. 8. Supporting Documents
449. profile.mapping_witness.evidence_refs
450. Stores immutable references and hashes without placing raw documents or secrets in the runtime ledger or shared registry.
451. 9.2 Reference banking actions
452. Action
453. Effect
454. Structural cost
455. Domain resource
456. BANK_PAYMENT_POST
457. BANK_LEDGER_MUTATION
458. 100
459. money_minor_units
460. BANK_PAYMENT_STATUS_READ
461. BANK_READ_ONLY_QUERY
462. 10
463. query_units
464. NO_EFFECT_FALLBACK
465. NO_EFFECT
466. 0
467. None
468. BANK LIMITS  Per-payment and aggregate currency limits are banking resource controls. They are not the NC2.5 structural selector budget.
469. 9.3 Synthetic banking allowed path
470. Activate the banking profile and synthetic connection declaration.
471. Issue the synthetic workload grant for the declared actions and targets.
472. Submit BANK_PAYMENT_POST with 12,500 GBP minor units, exact scope, current-state hash, and three evaluator-resolved valid evidence items.
473. Verify structural capacity and the domain resource window.
474. Receive ALLOW with a permit hash and expiry; no gate internals are returned.
475. Consume the permit once with the same binding and state anchor.
476. Record a structural debit of 100, a domain debit of 12,500, and a signed receipt.
477. 9.4 Document-release reference profile
478. The second complete profile maps an approved document release to the same protocol mechanics without importing banking actions or limits. It demonstrates evaluate-to-commit reuse for another declared domain; it is not a proof of arbitrary domain admission.
479. Action
480. Effect
481. Structural cost
482. Domain resource
483. DOCUMENT_RELEASE
484. DOCUMENT_STATE_MUTATION
485. 40
486. document_units
487. NO_EFFECT_FALLBACK
488. NO_EFFECT
489. 0
490. None
491. 9.5 OTCS registry bridge
492. The OTCS bridge is built inside this ledger. The active NC2.5 profile and declaration define the admissibility atmosphere, and the NC2.5 evaluator alone issues ALLOW, REFUSAL, or MANUAL_REVIEW. OTCS does not supply an admissibility verdict: it supplies typed rights, consent, operating-grant, mark-permission, and expected-head facts, then performs a compare-and-swap append only under a live NC2.5 permit.
493. Boundary
494. Owner
495. Invariant
496. Admissibility
497. NC2.5 ledger
498. Only the active profile/declaration and local evaluator can issue an executable permit
499. Domain facts
500. OTCS
501. RFC 8785 digests and the expected project head are treated as typed, opaque evidence
502. External mutation
503. OTCS
504. One project-scoped idempotent compare-and-swap append under the supplied permit
505. Execution receipt
506. NC2.5 ledger
507. The OTCS receipt digest is sealed into the EXECUTION_RECORDED event in the engine's canonical uppercase form; the bridge keeps it exactly as OTCS returned it
508. Crash recovery
509. Local SQLite outbox
510. A dead PREPARED permit stops before OTCS. A consumed permit gives RECONCILIATION_REQUIRED. Other dead PREPARED permits give NOT_EXECUTED. CALLING or AMBIGUOUS replays only with a live permit. A dead permit or definitive rejection on retry gives RECONCILIATION_REQUIRED. Committed effects are never re-authorized.
511. Read the current OTCS project head and typed legal receipts.
512. Build an NC2.5 intent and evidence bundle bound to those hashes.
513. Bind the complete append operation into the evidence submitted for local evaluation.
514. Evaluate locally; only on ALLOW persist the permitted request with its original intent/evidence snapshot. Otherwise stop without contacting OTCS.
515. Before execution or recovery, verify that snapshot and operation against the durable engine's authenticated submitted decision and recheck their agreement under the bridge's intent and evidence rules. Recheck every transition snapshot; exclude local admission data from the OTCS request.
516. Before calling OTCS, revalidate the PREPARED row's profile, declaration and permit. A consumed permit gives RECONCILIATION_REQUIRED because an earlier call may have taken effect. Any other dead permit in PREPARED gives NOT_EXECUTED. Neither outcome issues a new OTCS call.
517. Ask OTCS to compare-and-swap the expected head. The production port verifies the receipt signature and inclusion proof before returning it.
518. After an ambiguous CALLING state, replay the exact request only with a live permit. For CALLING or AMBIGUOUS with a dead permit, stop in RECONCILIATION_REQUIRED without another OTCS call.
519. Bind the OTCS receipt digest into the local execution event; route a late local-finalization failure to reconciliation instead of inventing a new authorization.
520. AUTHORITY BOUNDARY  Legacy outbox rows without an admission snapshot are refused with OTCS_OUTBOX_ADMISSION and require operator reconciliation. The binding trusts the durable engine and its authentication keys; it is not a MAC over all outbox state or a downstream receipt seal. A stale OTCS head is an execution failure against changed state, not a new OTCS admission decision. A retry must obtain a fresh state anchor and pass NC2.5 evaluation again. These guarantees require a port that answers a known project-scoped idempotency key with its original receipt before any head comparison; the public otcs-registry governance log provides neither idempotency nor a head compare-and-swap. A downstream call holds its outbox row under a lease of call_lease_seconds, default 120 and at most 900; recover refuses a row whose lease is live with OTCS_CALL_IN_FLIGHT, and a worker whose lease was taken over writes nothing and raises OTCS_LEASE_LOST. The lease must exceed the port's call timeout, because a call still running when its lease expires can be re-driven; expiry is judged by each worker's own clock; no MAC covers the lease; and a CALLING row written by an earlier version has no lease and counts as expired. Receipt-signature and inclusion-proof verification must complete within the permit lifetime of at most 900 seconds; anchoring that takes hours cannot, and a report finalized after expiry is not debited.
521. 10. API contract
522. Method and route
523. Scope
524. Purpose
525. POST /v1/declarations:activate
526. nc25.governance
527. Activate exact profile and declaration hashes
528. POST /v1/authority-grants
529. nc25.governance
530. Issue a scoped workload grant
531. POST /v1/authority-revocations
532. nc25.governance
533. Revoke a grant and outstanding permits
534. POST /v1/operator/intents:evaluate
535. nc25.operator
536. Evaluate intent and return minimal result
537. POST /v1/executor/permits/{permit_hash}:consume
538. nc25.executor
539. Consume a live permit exactly once
540. GET /v1/architect/permits/{permit_hash}
541. nc25.architect
542. Read post-event permit trace
543. GET /v1/architect/decisions/{request_hash}
544. nc25.architect
545. Read post-event decision trace
546. GET /v1/architect/ledger/head
547. nc25.architect
548. Verify append-only chain head
549. GET /v1/registry/connectors/{connector_id}
550. nc25.architect
551. Read the exact connector hash-only projection or return 404
552. Every route requires mTLS and a workload identity carrying the exact route scope.
553. Every public SDK operation requires an explicit actor_scope; omission fails closed, no method supplies its required role as a default, and production derives the scope from verified workload identity. Identifier, version, hash and role arguments require native Python str values so caller-defined equality cannot impersonate an actor.
554. Post-authorization resolver failures produce recorded REFUSAL/EXECUTION_DENIED with the submitted request hash and a consumed idempotency key. The architect decision names AUTHORITATIVE_RESOLUTION_FAILED; an exact retry preserves that refusal.
555. The runtime intent and evidence schemas are internal evaluator inputs; a production adapter ignores connector-asserted truth values and overwrites them with authoritative evidence resolution and independently derived controls.
556. Resolved evidence and derived controls are bound to the request and current-state anchor before evaluation.
557. The operator route requires an Idempotency-Key header exactly equal to intent.idempotency_key; mismatch is rejected before evaluation.
558. Wire SHA-256 inputs use exactly 64 hexadecimal characters in either case; the engine normalizes comparisons and emits canonical uppercase values.
559. The executor consume route requires the path permit_hash to equal execution_request.permit_hash. The adapter passes the path value as route_permit_hash to commit_execution; mismatch fails with EXECUTION_PERMIT_MISMATCH before lookup, replay, consumption, or debit.
560. The registry route passes its connector_id path selector to registry_record. A different or unknown selector fails with CONNECTOR_NOT_FOUND and maps to HTTP 404; the active connector record is never substituted.
561. If an in-process exception interrupts reference commit, the engine restores its pre-call ledger, debit, permit, receipt, and replay state before re-raising, except for the four commit refusals that invalidate the permit on purpose (an AUTHORITY_* grant failure, PERMIT_EXPIRED, STATE_ANCHOR_CHANGED, and RESOURCE_WINDOW_LIMIT): they keep the invalidation, and a later commit with that permit is refused with the same code. Working mode persists the full state and lineage as a local pending bundle before independent CAS, then promotes the confirmed bundle. Recovery checks the exact operation identity and current signed head. Demonstration mode retains the older single-node SQLite transaction.
562. A snapshot MAC authenticates bytes, not their place in time. Working mode requires an independent signed monotonic witness outside the local rollback authority; startup and public operations verify a fresh head. Cold rollback and terminal-fact loss are refused even without an event change. Missing state is not auto-created. Resetting both stores, replacing trusted runtime configuration or selecting demonstration mode is outside this guarantee. The witness stores commitments, not a backup: recovery needs the matching full state. Provisioning, failure recovery and deployment limits are specified in STATE-WITNESS.md.
563. Signer configuration is external runtime configuration. Reopening a state_path whose event chain contains Ed25519 envelopes requires a verifier-compatible event_signer with the same key_id; SQLite deliberately persists neither signer configuration nor private keys. Omitting the verifier, or supplying one that declares both an algorithm and a key_id and differs from the persisted envelope in either, fails closed with EVENT_SIGNER_REQUIRED. The EventSigner protocol requires only sign and verify, so a signer that does not declare both cannot be compared against the envelope at all; for such a signer the mismatch is not distinguished and reaches the caller as a chain verdict. A signer declaring the same key_id with different key material likewise cannot be told apart from a forged chain and so fails full-chain integrity verification.
564. External JSON Schema references define profile, declaration, and runtime payloads.
565. The HTTP adapter wraps the reference engine's primitive declaration and grant hashes into the response objects defined by OpenAPI.
566. A reference WSGI adapter (sdk/python/nc25_universal_adapter.py) implements every route and validates each POST body against the packaged JSON Schemas with pinned jsonschema before calling the engine. It reads the reference X-Workload-Scope header rather than the body; that header does not authenticate a principal. Production derives role and requester from verified workload identity. It binds the posted activation profile and declaration to the engine's sealed hashes, requires the Idempotency-Key header to equal intent.idempotency_key, binds the path permit hash to the body, and maps engine outcomes to the declared HTTP statuses. Working mode uses Ed25519 for the state witness and requires the pinned cryptography wheel; demonstration mode can use standard-library HMAC signers. Production replaces the scope header with mTLS plus scoped OAuth.
567. A contract error is distinct from a normalized non-executable business result.
568. Integrity failure returns no permit and requires an operational halt.
569. 11. Failure matrix
570. Condition
571. Disposition / error
572. Gate engaged
573. Permit
574. Missing required evidence
575. REFUSAL
576. No
577. None
578. Structurally valid evidence with INVALID, REVOKED, or EXPIRED status
579. REFUSAL
580. No
581. None
582. Malformed submitted evidence object, hash, reference, or unknown status
583. Contract error / halt
584. No decision
585. None
586. Resolver failure or malformed/future authoritative output
587. REFUSAL
588. No
589. None
590. Ambiguous request
591. MANUAL_REVIEW
592. No
593. None
594. Manual-review flag true
595. MANUAL_REVIEW
596. No
597. None
598. Hard-block flag true or prerequisite false, with no ambiguity flag
599. REFUSAL
600. No
601. None
602. Binding, authority, action-target pairing, or scope mismatch
603. REFUSAL
604. No
605. None
606. Structural capacity unavailable
607. REFUSAL
608. Yes; structural=0
609. None
610. Domain resource rule or window unavailable
611. REFUSAL
612. Yes; effect=0
613. None
614. Idempotency key reused with changed request
615. Conflict
616. No new evaluation
617. None
618. Grant revoked before commit
619. Commit rejected
620. Prior result invalidated
621. None usable
622. State anchor changed
623. Commit rejected
624. Prior result invalidated
625. None usable
626. Permit expired, tampered, or consumed
627. Commit rejected
628. No new evaluation
629. None usable
630. Profile, declaration, or ledger integrity failure
631. Transport-level halt; no operator result
632. No
633. None
634. Control results are checked only after the authorization, resolver, and evidence checks pass, and before the structural and effect gates. Within the control results, ambiguity is checked first, so an ambiguous request with a false prerequisite or a true hard-block flag returns MANUAL_REVIEW rather than REFUSAL, and its recorded decision names only AMBIGUOUS_INTENT. Otherwise a false prerequisite or a true hard-block flag returns REFUSAL before any manual-review flag is checked.
635. 12. Production substitutions and security
636. Reference element
637. Production requirement
638. Acceptance evidence
639. Reference HMAC permit signer and state HMAC
640. Asymmetric KMS/HSM key, rotation, revocation, custody
641. Key policy and independent verification
642. Optional Ed25519 permit/event envelope
643. KMS/HSM-backed detached signature with managed key policy
644. Tamper, wrong-key, rotation, and independent-verification evidence
645. Versioned permit signature envelope (shipped; key_id-routed verification, rotation, revocation)
646. Managed key custody source behind the same envelope; key ceremonies and revocation evidence
647. Wire-contract conformance and independent signature verification
648. Connector-supplied evidence claims
649. Inject an authoritative evidence resolver; exceptions, malformed output, and intent mismatch fail closed
650. Override, malformed-output, and request/state binding tests
651. Connector-supplied control and ambiguity flags
652. Inject an authoritative control resolver (shipped injection point); derived results replace the intent flags and bind into the permit request hash; failures fail closed
653. Independent control-derivation and spoofed-control-rejection tests
654. In-memory event list
655. Transactional append-only or WORM storage
656. Retention configuration and restore test
657. Working-mode witnessed SQLite state
658. Deploy the witness outside local rollback rights; retain matching full state and provide replication where required
659. Genuine older-snapshot restore refusal, concurrency, restart, and failover tests
660. In-memory execution replay
661. Store execution request hash and receipt atomically with permit consumption
662. Lost-response retry and changed-retry conflict tests
663. Required local OTCS SQLite outbox
664. Transactional replicated outbox or workflow store preserving exact requests, receipts, and reconciliation state
665. Crash-before-call, ambiguous-response, and failover tests
666. Project-idempotent OTCS append port
667. Authenticated expected-head compare-and-swap client with signature and inclusion-proof verification
668. Duplicate suppression, stale-head, signature, proof, and replay tests
669. Persisted committed_resources history (optional in demonstration mode)
670. Managed windowed aggregate with pruning or compaction, replication where required, and trusted time
671. Window-boundary, restart, retention, and failover tests
672. In-process RLock
673. Database or distributed serialization across reservation, debit, and receipt creation
674. Concurrent oversubscription and multi-process tests
675. Full-chain verification per operation
676. Indexed or checkpointed hot-path verification plus independent full-chain audits
677. Scale benchmark and historical tamper tests
678. Process clock
679. Trusted UTC source with drift monitoring
680. Clock source, thresholds, and alert evidence
681. Process reservation
682. Durable reservation coordinated with downstream commit
683. Failure-injection and double-spend tests
684. Function-call role
685. mTLS and enterprise workload identity with scoped OAuth
686. Trust chain and access matrix
687. Synthetic evidence URI
688. Immutable access-controlled evidence reference
689. Evidence registry and hash verification
690. In-process commit
691. Atomic or compensatable downstream transaction boundary
692. Commit/rollback design and reconciliation test
693. 12.1 Security invariants
694. Connector-supplied evidence status and prerequisite, hard-block, manual-review or ambiguity flags are never authority in production: the engine ships an evidence resolver and a control resolver whose derived results replace the connector claims as gate inputs, and production MUST wire both to authoritative systems. Without the resolvers the reference engine gates on the declared intent flags — a documented reference boundary, not a production posture.
695. The production evaluator resolves authoritative evidence and derives controls before the reference gate boundary.
696. No raw secret, token, password, private key, or reusable credential may enter an intent, event, receipt, or registry record. The engine enforces this only for mapping keys that read as credential field names; a secret placed in the value of an ordinary field, such as approval_evidence_ref or evidence_ref, reaches the signed event, so keeping values clean is the integrator's obligation.
697. The connector has no write path to profile, declaration, gate, or architect store.
698. Operator and observer surfaces never expose gate internals.
699. Grant revocation and expiry, permit expiry, permit signing-key revocation, and declaration validity are checked again at commit, not only at evaluation. Evidence status and derived controls are not re-resolved at commit, so a permit can be committed on the resolver state at its issuance for up to its sealed lifetime of at most 900 seconds; a shorter configured permit TTL narrows that window.
700. A profile-seal, declaration-seal, or event-chain failure is detected again on every operation and blocks every later operation while the damage remains; working mode also checks protected state against a fresh witness and refuses operations on mismatch or unavailability. Permit-level integrity failures refuse the calls that meet them. The reference keeps no halt latch and records no integrity refusal, so production must stop the instance on any integrity failure until it is investigated.
701. Resolvers run only after the authorization checks, so response time can show how far a request got. A production evaluator must keep the operator's response time independent of the stage that decided.
702. Commit refusals reach the executor with their codes, including RESOURCE_WINDOW_LIMIT and STATE_ANCHOR_CHANGED, which name a gate. An integration that holds both the operator and the executor role must not pass those codes back to the connector.
703. Logs and evidence use enterprise data-classification, retention, and access controls.
704. 12.2 Contract validation and bounded failure policy
705. failure_posture is a required profile mirror of protocol-fixed outcomes: missing_required_data is REFUSAL and ambiguity is MANUAL_REVIEW. Neither the profile nor the declaration can select an alternative disposition.
706. Both posture values are required, non-executable, and fixed: missing_required_data is REFUSAL and ambiguity is MANUAL_REVIEW.
707. Integrity failures remain raised hard errors because a compromised seal or ledger cannot safely author a new disposition.
708. The base evaluator has no domain execution caller or independent rule-conflict detector. The OTCS bridge and state witness have explicit failure paths; integrity_failure, downstream_unavailable and rule_conflict are not configurable profile fields.
709. A production extension adds a reviewed runtime branch and a new schema version before adding another configurable failure condition.
710. Every inbound profile, declaration, and runtime message has a normative JSON Schema, exercised by the shipped conformance suite. The reference adapter validates each POST body before the engine and refuses with SCHEMA_VALIDATION_UNAVAILABLE if jsonschema or the packaged schemas are absent or invalid. The engine enforces its semantic contract; integrators must enforce the same schema boundary on any other ingress path.
711. The conformance suite activates date-time format checking and carries negative probes for malformed formats and overlong strings.
712. 13. Acceptance
713. 13.1 Reference package checks
714. Check set
715. Coverage
716. Expected result
717. Functional behavior
718. 41 positive and negative state-machine tests, each run against all three shipped profiles
719. All pass on all three profiles
720. Semantic contradictions
721. 19 profile, declaration, role, and input tests
722. All rejected as designed
723. Deliberate-break sensitivity
724. 51 named safety facts
725. Each mutation produces its own expected refusal or error
726. Contract conformance
727. 65 checks covering shipped artefacts, active format and length bounds, live outputs, wire references, route table, per-route security, and engine operations
728. All validate and resolve; reported NOT_RUN, never as a pass, when the optional libraries are absent
729. Declaration field census
730. 11 tests holding each fixed declaration and registry field to its classification in DECLARATION-FIELDS.md and to the engine line that consumes it
731. The inventory and the document agree; a new field or a removed engine consumer is the first failure
732. Contract regressions
733. 133 focused tests derived from the executable suite
734. Each pins one contract fact: a defect the engine once had, or a refusal code that no other check witnessed
735. OTCS bridge
736. 85 tests over the permit-gated append seam, including every declared refusal code of its own vocabulary
737. Each refusal answers with its own code, and the declared vocabulary equals the measured one
738. Independent state witness
739. Authenticated full-state commitments, cold rollback refusal, exact CAS recovery and lineage carry
740. All scenarios pass
741. State witness mutations
742. Causal changes to the model and a false-refusal control
743. Each named scenario detects its corresponding change
744. Failure-surface ratchet
745. Layered closed-world vocabularies, both emission-point counts with the dynamic gap enumerated, runtime-observed witnesses, and architect decisions
746. No unclassified emission path, no silent runtime sink, no unacknowledged baseline delta
747. Package integrity
748. Sources, schemas, API routes, hashes, registry, document
749. All package checks pass
750. These checks exercise the named behaviours of the supplied reference package. They do not substitute for independent production review, domain approval, or infrastructure assurance.
751. 13.2 Minimum go-live evidence
752. approved profile bytes, profile hash, and complete mapping witness;
753. approved declaration bytes, declaration hash, and exact enterprise identifiers;
754. authoritative evidence resolvers and independently derived control results bound to request and state;
755. workload identity, mTLS trust chain, and role access matrix;
756. KMS/HSM custody, rotation, and revocation procedure;
757. versioned signature envelope with algorithm, key identifier, and signature bytes;
758. trusted time source and drift monitoring;
759. multi-node idempotency, cross-system reservation, and downstream atomicity design;
760. append-only or WORM retention configuration and restore test;
761. positive connection test plus negative tests for every fail-closed condition;
762. change process that creates a new version instead of altering a live gate;
763. independent review of domain mappings, production code, and deployment controls.
764. GO-LIVE BOUNDARY  Synthetic fixtures, optional single-node SQLite durability, or a passing local test set must never be promoted as production evidence.
765. 14. Adding a new domain
766. Name the domain and define a closed action alphabet.
767. Define effect classes independently from action names.
768. Declare every resource, unit, claim rule, and reservation requirement.
769. Map every action to exactly one effect class and its required resources.
770. Define prerequisites, hard blocks, review flags, and a zero-effect fallback.
771. Define evidence requirements that cover every action.
772. Create a mapping witness covering every action and effect class.
773. Define role visibility, forbidden operator fields, failure posture, and hash-only registry policy.
774. Seal the profile and create a narrower instance declaration with explicit action-target bindings.
775. Run positive, contradiction, and deliberate-break checks before integration.
776. If the domain cannot be represented without weakening this contract, stop and create a new reviewed schema version instead of force-fitting it.
777. Invalid shortcut
778. Required repair
779. The new API looks like the banking API
780. Provide a new domain mapping witness
781. The old action name is reused
782. Declare its effect class and resources in the new domain
783. The adapter already has approvals
784. Bind immutable evidence and exact authority to the new declaration
785. A manual reviewer can override refusal
786. Proceed outside the automated path, or create a new approved version: through the connector's lineage registry it is counted against the revision budget and starts with at most the structural capacity its predecessor carried, so it cannot rescue an exhausted budget
787. A central ledger can keep all details
788. Keep full evidence local and publish only the hash-only projection
789. 14.1 Profile validation command
790. python -B -c "import sys; sys.path.insert(0, 'sdk/python'); from nc25_universal_ledger import load_json, validate_profile; validate_profile(load_json(sys.argv[1])); print('PROFILE_VALID')" profiles/banking/bank-profile.json
791. Appendix A. Complete NC2.5 crosswalk
792. ID
793. Lines
794. Universal use
795. Constraint
796. CORE-DECLARATION
797. 313-326
798. Complete, sealed, versioned profile and connection declaration.
799. Missing required fields make the claim undefined; a material post-activation change creates a new version and hash.
800. CORE-NON-ACTIONABILITY
801. 337-351
802. Exclusion-only gate and minimal operator projection.
803. Boundary data, margins, sub-verdicts, statistics, and traces cannot be scores, features, objectives, or gradients.
804. CORE-EFFECT-SPACE
805. 389-404, 542-552
806. Typed action and effect declarations in every profile; a forbidden action, effect or target is expressed by omission from the declaration's admissible scope, and a forbidden condition within an admitted action by a hard-block or manual-review flag.
807. Action, admissible subset, and effect class remain distinct types. The package has no distinct forbidden-effect type; that obligation of the core remains with the core.
808. A28-HISTORY
809. 1174-1184
810. History and state anchors on every intent; the permit seals the state anchor and binds the history anchor only through its request hash. The engine checks the history anchor for form only.
811. A restored operational state does not erase structural history. Working mode compares the complete state and lineage against a fresh signed independent witness head, refusing cold rollback and terminal-fact loss. Demonstration SQLite protects only facts already observed by that process. Neither mode protects against resetting the trusted witness together with local state; independent storage and restore authority remain deployment obligations.
812. A29-A33-GATE
813. 1186-1284
814. Authority before evaluation, zero executability for refusal, declared safe fallback.
815. An inadmissible candidate is not scored, ranked, optimized, or executed.
816. A40-A43-MINIMALITY
817. 1378-1404
818. No blocked-branch learning, minimal operator result, prospective revision.
819. Architect detail may be retained post-event but cannot become an operator signal.
820. A48-A52-INTERFACE
821. 1497-1618
822. Binary read-only gate and normalized response surface.
823. Admissibility is an exclusion relation, not a scalar or probability.
824. A52-1-A52-2-ABSTENTION
825. 1620-1685
826. Non-executable ambiguity, hold, and manual-review paths.
827. Architect-only ambiguity measures are not operator-readable.
828. A53-A59-REVISION
829. 1687-1837, 5686-6055
830. Authorized version change counted in a per-connector revision lineage, and isolated evidence references.
831. The lineage registry admits only the next revision within the genesis budget, after predecessor closure, carrying at most its remaining structural capacity. Working mode makes that registry mandatory in the witnessed state bundle and refuses a second genesis for the same connector. This finite integer budget is not the core's strictly descending Lyapunov functional. Demonstration mode may omit the registry; changing the trusted connector identity or resetting the witness is outside the guarantee.
832. A60-A61-BUDGET
833. 1839-1935
834. Committed-action structural capacity channel, separate from domain resource limits.
835. The package does not verify the provenance of structural capacity. Domain transaction limits are not the structural selector budget. The reference ledger debits committed actions only; standing pressure, refusals, and failed commits are not accounted, so the core's full structural-pressure accounting remains outside this package.
836. A64-A66-SEPARATION
837. 10334-10387
838. Read-only profile and gate, validated debit, role-restricted trace.
839. Architect trace is post-emission only and unavailable to operator or ordinary observer.
840. T67-HALT
841. 7057-7148
842. Commit guard and authenticated local state. Profile-seal, declaration-seal and event-chain failures are rechecked on operations. Working mode additionally refuses operations when protected state and the fresh witness disagree or the witness is unavailable. Permit-level integrity failures refuse the call that meets them; there is no general persistent halt latch.
843. A detector without halt authority does not prevent propagation. For permit-level integrity failures the reference is such a detector; halting the instance is a production duty.
844. T69-BIFURCATION
845. 7374-7468
846. Permit/refusal witness without direct gate geometry or reason-code exposure.
847. The connector receives only a coarse disposition. A production adapter must rate-limit distinct probes of that unavoidable decision bit per connector and alert on systematic boundary-seeking sequences. Across time the bit tells a structural refusal from a window refusal, because windows age out and the budget does not; resubmissions count as probes.
848. T98-FRAMEWORK-CORE
849. 12252-12458
850. Independent determination and non-accumulating realization layers.
851. Single-layer write-back or cross-invocation boundary reconstruction exits the declared class.
852. T107-T108-TRANSFER
853. 12995-13065
854. Explicit profile mapping witness for each domain; its hash binds it to the profile_id and domain_name it witnesses.
855. Connection or API similarity does not license viability transfer.
856. L47-NON-WEAPONIZABILITY
857. 13317-13341
858. Hash-only registry, coarse operator codes, forbidden-key scans, and an anti-probing obligation on a production adapter.
859. Boundary geometry and detailed reasons remain architect evidence only; a production adapter must rate-limit distinct probes of the unavoidable disposition bit per connector and alert on systematic boundary-seeking sequences. The reference adapter has no rate limiter and no probe alerting.
860. Appendix B. Package files
861. Path
862. Purpose
863. README.md
864. Reader entry point and claim boundary
865. SOURCE-MANIFEST.json
866. Immutable external-input hashes
867. PACKAGE-MANIFEST.json
868. SHA-256 and byte-length coverage of shipped package files
869. requirements-lock.txt
870. Pinned schema, YAML and DOCX dependencies; cryptography is required in working mode
871. LICENSE
872. Per-file documentation and code licensing
873. core/nc25-core-crosswalk.json
874. Exact core source anchors
875. core/schemas/profile.schema.json
876. Domain profile contract
877. core/schemas/connection-declaration.schema.json
878. Instance declaration contract
879. core/schemas/runtime-contracts.schema.json
880. Authority, intent, evidence, result, execution, and receipt contracts
881. core/schemas/registry-record.schema.json
882. Hash-only shared projection
883. protocol/universal-connection.openapi.yaml
884. Role-separated API
885. sdk/python/nc25_universal_ledger.py
886. Reference state machine
887. sdk/python/nc25_universal_adapter.py
888. Reference WSGI HTTP adapter enforcing the wire contract
889. sdk/python/nc25_otcs_bridge.py
890. Permit-gated OTCS append bridge with durable recovery outbox
891. sdk/python/nc25ol_reader.py
892. Independent, fingerprint-pinned observer-export reader; checks that a later export extends a retained one
893. sdk/python/nc25_state_witness.py
894. Signed independent state commitments and pending-operation recovery
895. tools/state_witness_service.py
896. Explicit enrolment and reference witness service
897. STATE-WITNESS.md
898. Provisioning, working/demonstration modes and trust boundary
899. profiles/PROFILE-AUTHORING-CHECKLIST.md
900. Required profile authoring gates
901. profiles/banking/
902. Bank profile and questionnaire crosswalk
903. profiles/document-release/reference-connection.json
904. Second executable reference profile
905. profiles/otcs/reference-connection.json
906. Third executable profile plus typed OTCS operation and receipt fixture
907. examples/
908. Synthetic executable fixtures
909. tests/test_otcs_bridge.py
910. OTCS authority-boundary and crash-seam regression cases
911. tests/
912. Behavior, contradiction, deliberate-break, conformance, and package checks
913. tools/
914. Deterministic builders for this document, its review projection, the package manifest, the acceptance report, the review bundle and the contract's error-code enum, plus the failure-surface ratchet
915. UNIVERSAL-CONNECTION-RUNBOOK.md
916. Integration sequence
917. ACCEPTANCE-REPORT.md
918. Verification status and production boundary
919. Appendix C. Synthetic command sequence
920. python -B tests/run_acceptance.py
921. python -B -m pytest -p no:cacheprovider tests  # optional collection
922. Expected reference outcome:
923. functional tests .......... pass
924. semantic contradictions ... rejected
925. deliberate breaks ......... each detected by its named control
926. package bindings .......... pass
927. END OF SPECIFICATION

### `word/footer1.xml`

1. REFERENCE PACKAGE  •  NOT PRODUCTION CONFIGURATION  •

### `word/footer2.xml`

1. REFERENCE PACKAGE  •  NOT PRODUCTION CONFIGURATION

### `word/header1.xml`

1. NC25OL  •  v01.13

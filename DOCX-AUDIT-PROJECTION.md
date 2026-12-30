# DOCX Audit Projection

This deterministic projection exposes the shipped DOCX text, package inventory,
relationships, content types and core metadata. The package manifest identifies the binary.
Item numbers count the paragraphs with visible text in each part, in document order, so
inserting or removing an earlier paragraph renumbers the items after it; cite an item by its text.

## Source binding

- Format: `nc25-docx-audit-projection/v1`
- Source: `NC25OL Specification v01.13.docx`
- Source bytes: `79896`
- Source SHA-256: `176DA9B05E8ACCD7970D06CA640DBD47A4B7530A05EDE21E196CAE3BB0FAE1D4`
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
| `word/document.xml` | 451001 | `865D258FF55A79314E2CACEA62861EE0B7483B98A90F41B0443A153F67469B16` |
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
4. Domain-neutral connection contract and executable examples
5. Document
6. Value
7. Version
8. 01.13.04
9. Date
10. 26 December 2026
11. Author
12. Maksim Barziankou (MxBv)
13. Affiliation
14. The Urgrund Laboratheory
15. Licence
16. CC BY 4.0 (specification) • MIT (code) • noncommercial (weights-propose)
17. Status
18. Reference and conformance package
19. Core anchor
20. NC2.5 v3.0 • DOI 10.17605/OSF.IO/69XJV
21. Core SHA-256
22. 20F1EA17E0B986627CAD9AFA7C02E1DC5088C43A779435E5A38F11E43A06C9C3
23. DECISION  Use one universal protocol for connection mechanics, but require an explicit domain profile and instance declaration before any system can become executable.
24. What a receiving institution can determine
25. which exact objects must be declared and signed before activation;
26. which role may activate, submit, evaluate, consume, observe, or audit;
27. which runtime sequence produces a single-use permit;
28. which failures remain non-executable;
29. which evidence stays local and which closed record may enter a registry;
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
59. Local full evidence and shared closed record
60. 9
61. Reference profiles
62. Banking, document-release, OTCS registry, Lineage, weights-propose, and outgoing-wire mappings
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
82. A universal connection ledger is feasible when universality is confined to the protocol boundary and the domain is expressible by the declared contract. The same lifecycle, hashes, roles, state machine, refusal posture, reservation semantics, and receipt chain can serve such domains. The domain selector cannot be universalized by assumption, and every domain must declare how its actions map to effects, resources, controls, evidence, and a mapping witness.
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
102. banking, document-release, OTCS registry, task-handoff, Lineage, weights-propose, and outgoing-wire profiles sharing one admission and receipt contract;
103. a local SDK example and profile for task delegation, result return and escalation;
104. a local verification set for positive, contradictory, and deliberately broken cases.
105. 1.2 What this package is not
106. a payment rail, core-banking system, policy engine, or legal approval;
107. an automatic proof that a concrete deployment belongs to an NC2.5 class;
108. a central store for raw intent, evidence, personal data, or gate internals;
109. a production identity, cryptographic key, time, or transactional system.
110. 2. Relationship to NC2.5
111. The package is anchored to one read-only NC2.5 v3.0 source file. The source hash is repeated in the profile, declaration, source manifest, and crosswalk. The package translates declared interface and separation constraints into an engineering contract; it does not modify the core or turn conditional structural results into deployment guarantees.
112. Anchor
113. Value
114. File
115. NC25_v3_0_patched_v4.tex
116. Version
117. 3.0
118. DOI
119. 10.17605/OSF.IO/69XJV
120. SHA-256
121. 20F1EA17E0B986627CAD9AFA7C02E1DC5088C43A779435E5A38F11E43A06C9C3
122. Bytes / lines
123. 1,414,184 bytes / 14,228 lines
124. Package posture
125. Read-only input; no source modification
126. 2.1 Load-bearing translations
127. Core anchor
128. Lines
129. Engineering consequence
130. CORE-DECLARATION
131. 313-326
132. Complete, sealed, versioned profile and connection declaration.
133. CORE-NON-ACTIONABILITY
134. 337-351
135. Exclusion-only gate and minimal operator projection.
136. A29-A33-GATE
137. 1186-1284
138. Authority before evaluation, zero executability for refusal, declared safe fallback.
139. A64-A66-SEPARATION
140. 10334-10387
141. Read-only profile and gate, validated debit, role-restricted trace.
142. T67-HALT
143. 7057-7148
144. Commit guard and authenticated local state. Profile-seal, declaration-seal and event-chain failures are rechecked on operations. Working mode additionally refuses operations when protected state and the fresh witness disagree or the witness is unavailable. Permit-level integrity failures refuse the call that meets them; there is no general persistent halt latch.
145. T98-FRAMEWORK-CORE
146. 12252-12458
147. Independent determination and non-accumulating realization layers.
148. T107-T108-TRANSFER
149. 12995-13065
150. Explicit profile mapping witness for each domain; its hash binds it to the profile_id and domain_name it witnesses.
151. L47-NON-WEAPONIZABILITY
152. 13317-13341
153. Closed registry projection, coarse operator codes, forbidden-key scans, and an anti-probing obligation on a production adapter.
154. NON-ACTIONABILITY  The operator receives only a normalized permit or non-executable result. Gate geometry, margins, thresholds, sub-verdicts, reason vectors, and retained statistics stay outside operation selection.
155. 2.2 Accounting registers and their limits
156. The hash-chained event ledger is an immutable append-only record of the declared event types, genealogy and not load. Permit-state changes that append no event (reservation expiry; grant-validity invalidation at evaluation replay; invalidation by permit signing-key revocation) are visible in permit state only. A commit that refuses an execution report of a known permit that is not consumed and is invalidated, or that it invalidates for its grant, its expiry, its state anchor or its resource windows, appends EXECUTION_REPORT_REFUSED with the permit hash, the request hash, the reported outcome and downstream receipt hash, and the refusal code. It does so for the first such report of each outcome of the permit that names the permit's own connector and binding, so an invalidation whose report named another connection, or whose event could not be appended, stays in permit state only until a later refused report of the permit is recorded. A report that arrives after the end of the declaration is recorded in the same way, under the reason its permit already carries or else PERMIT_EXPIRED. Permit key custody appends no event. The revoked key set is held in engine state, and permit signer rotation is process-local runtime configuration reflected only in the key_id of later permit signatures. An event signer rotation is an event, EVENT_SIGNER_ROTATED.
157. The structural budget is a monotone committed-action counter read by the gate. It debits committed actions only; standing pressure, refusals, and failed commits are not accounted, so it is narrower than the core's structural-pressure accounting.
158. A profile may let an action that opens an obligation hold an amount of the budget in the declaration's escrow (structural_escrow) and let the action that discharges it draw on that escrow (draws_on_escrow). Holding and drawing actions mutate external state, the safe fallback does neither, and the profile, and again a declaration over the actions it selects, has holders if and only if it has drawers, all at one amount. The free budget and the escrow together fall by each committed action's cost and never grow. While each obligation has at most one discharge in flight and one committed, the escrow covers the discharge of every open obligation at the structural gate; resource windows, controls and grant validity still apply, and the escrow of an obligation never discharged stays locked. The cover holds across a revision, because close_for_revision carries the escrow whole or is refused, with REVISION_ESCROW_IN_FLIGHT while a permit of a drawing action is live and with REVISION_ESCROW_NOT_COVERED unless the successor declares a structural capacity of at least the escrow carried and selects a drawing action at a cost no higher than its predecessor's; open obligations therefore delay a revision to a successor that could not discharge them until enough of them are discharged. The escrow of a live holding permit is carried too, because that permit may still commit in the predecessor, and if it ends without a commit its amount stays locked in the successor. A discharge that costs less in the successor leaves the rest of its hold locked in the same way, and every later close has to carry a locked amount to a successor that meets the same conditions. These are conditions of close_for_revision. The registry takes the figures and the successor of a close from its caller, so a process that calls it itself can close for a successor that meets none of them.
159. Resource limits are sliding windows; committed amounts age out, so they are rate boundaries, not burden.
160. Revisions are counted and do not replenish the structural budget. Each declaration carries its revision index, its predecessor's hash and the lineage's revision budget; with the lineage registry, a successor activates only after its predecessor was closed for it, as the next index within the budget, with at most the capacity the predecessor carried (its free budget less what its live permits hold) and, apart from it, the predecessor's whole escrow with what its live holding permits would add, which never becomes free budget; the engine's close hands escrow only to a successor whose declared capacity holds it, so after it a successor declared smaller than the carried total gives up only free budget. A close by a direct call of the registry checks no successor document, and the successor then takes that escrow only up to its declared capacity. A close is final, so a successor document it is given must hash to the named successor, come with its profile when that is not the predecessor's, name the current core anchor, satisfy the declaration contract, be the next revision of the connector and end in the future; a successor that is not activated before that end cannot be activated later, and no other can take its place, so no declaration is then left that could discharge the obligations still open. This holds the core's separation of execution and revision budgets for one connector (core v2.1, Theorem 59). Working mode requires one protected bundle containing the lineage and all declaration states, confirmed by an independent monotonic witness; it refuses a missing, empty or stale local registry. Explicit demonstration mode retains the optional registry and does not provide this rollback guarantee. A revision does not empty the resource windows. Per resource the predecessor limits, it carries its commitments at their instants, the usage it took from its own predecessor and the claims of its live permits at their expiry, at most 64 entries, for which the entries of one instant are added together before older ones merge into the next later one, and the successor counts them in its own windows. A resource the successor does not limit is left behind.
161. The declaration enforces a non-negative capacity but does not encode its empirical origin. Any calibration or load-model evidence belongs to an external governance record; this package does not bind it.
162. 3. Architecture
163. 3.1 Seven contract layers
164. Layer
165. Object
166. Purpose
167. Write authority
168. 1
169. Domain profile
170. Types actions, effects, resources, controls, evidence, and witness
171. Governance only; new version
172. 2
173. Connection declaration
174. Binds one connector and exact instance scope to one profile hash
175. Governance only; new version
176. 3
177. Authority grant
178. Limits one workload subject by action, target, and time
179. Authority issuer
180. 4
181. Intent + evidence
182. Binds one proposed action to hashes, state, derived controls, and resolved evidence
183. Operator proposes; production adapter resolves evidence and controls
184. 5
185. Independent evaluator
186. Runs preflight and the binary structural/domain-resource-admissibility conjunction
187. Read-only over profile and declaration
188. 6
189. Reservation + permit
190. Temporarily reserves capacity and authorizes one exact commit
191. Evaluator issues; executor consumes once
192. 7
193. Local ledger + registry
194. Keeps full local evidence and a minimal closed shared projection
195. Append-only local writer
196. 3.2 Runtime data flow
197. PROFILE + DECLARATION  ──sealed hashes──►  GOVERNANCE ACTIVATION
198. AUTHORITY GRANT       ──scoped identity─►  OPERATOR INTENT + EVIDENCE
199. INTENT                ──read-only───────►  PREFLIGHT
200. PREFLIGHT PASS        ────────────────►  structural_gate AND effect_gate  # effect_gate checks domain-resource admissibility; it does not execute or simulate the external effect
201. 1 AND 1               ────────────────►  RESERVATION + SINGLE-USE PERMIT
202. EXECUTOR              ──same binding──►  COMMIT / FAILED / ABORTED RECEIPT
203. ALL EVENTS            ────────────────►  SIGNED LOCAL CHAIN
204. CLOSED PROJECTION     ──no raw content──►  OPTIONAL SHARED REGISTRY
205. 3.3 Trust boundaries
206. Connector-supplied evidence status, control flags and ambiguity flags are untrusted claims; the production evaluator resolves and derives them from authoritative systems.
207. Resolved evidence and derived controls are bound to the exact request and current-state anchor before gate evaluation.
208. The connector cannot activate, revise, or write the profile or declaration.
209. The evaluator does not expose its internal gate trace to the operator.
210. The executor cannot consume a refusal, hold, manual-review result, or expired permit.
211. The architect store is post-event and cannot feed a score back into action selection.
212. The observer sees normalized event messages only and has no mutating scope.
213. A registry projection is closed to identifiers, versions, hashes, the core anchor, status, activation time, the revocation flag, the ledger head and the receipt root; it carries no raw intent, evidence or gate trace.
214. 4. Roles and visibility
215. Role
216. OAuth scope
217. May do
218. Must not do
219. Governance
220. nc25.governance
221. Activate declarations and close them for a named successor; issue and revoke grants; rotate and revoke permit signing keys; rotate the event signing key
222. Submit operator intent; consume permit; override a live refusal
223. Operator
224. nc25.operator
225. Submit bound intent and evidence; receive minimal result
226. Read gate internals; write profile, declaration, or architect trace
227. Executor
228. nc25.executor
229. Consume one valid permit against the same binding and state
230. Execute without permit; reuse permit; change action or target
231. Architect
232. nc25.architect
233. Read post-event decisions, permits, recorded executions, chain head, and registry projection
234. Feed trace data into action selection or alter the live gate
235. Observer
236. No authority principal
237. Read normalized channel, message code, event time, and subject reference
238. Activate, evaluate, consume, or access architect evidence
239. SEPARATION  mTLS authenticates the connection; scoped workload identity authorizes the role. The four authority scopes are non-interchangeable.
240. 5. Contract objects
241. 5.1 Domain profile
242. Field group
243. Required content
244. Why it is load-bearing
245. Core anchor
246. File, version, DOI, SHA-256
247. Prevents silent rebinding to another source
248. Action alphabet
249. Action ID, description, effect class, structural cost, resources, and optionally the escrow it holds or whether it draws on the escrow
250. Closes the candidate type
251. Effect classes
252. Effect ID and external-mutation flag
253. Separates action from effect
254. Resource catalog
255. Unit, claim rule, reservation requirement
256. Makes domain capacity explicit
257. Controls
258. Prerequisites, hard blocks, review flags, safe fallback
259. Separates gate logic from workflow routing
260. Evidence requirements
261. Action coverage and evidence types
262. Prevents unsupported mapping
263. Mapping witness
264. Method, evidence, full action/effect coverage, hash bound to profile_id and domain_name
265. A witness cannot be carried unchanged into another profile; whether its mapping holds for a domain remains a review obligation
266. Roles and failure posture
267. Scopes, forbidden operator fields, non-executable outcomes
268. Preserves interface separation
269. 5.2 Connection declaration
270. binds one profile identifier, version, and canonical hash;
271. identifies one connector; runtime workload identity and permitted environments require external identity and transport enforcement;
272. narrows actions, effects, targets, explicit action-target bindings, and scope values;
273. declares a non-negative structural capacity independently from domain resource limits; capacity provenance is outside this schema;
274. states its place in the connector's revision lineage, namely its revision index, predecessor hash and revision budget, checked at activation against the lineage registry, which working mode requires; explicit demonstration mode without a registry activates only a genesis;
275. declares resource limits per intent and per time window;
276. names approval and authority issuers, revision authorities, a no-live-override constraint, and off-limits systems; other ownership and service-separation facts require external governance;
277. binds the mapping witness; declaration-level approval-evidence references are outside this schema.
278. 5.3 Runtime objects
279. Object
280. Binding
281. Executable?
282. Authority grant
283. Profile + declaration hashes, subject, connector, actions, targets, time
284. No
285. Intent
286. Grant, profile + declaration hashes, action, target, scope, state, resource claims
287. No
288. Evidence bundle
289. Intent ID, typed references, content hashes, evaluator-resolved status
290. No
291. Operator result
292. Intent and request hashes; normalized disposition
293. Only ALLOW carries a permit hash
294. Execution permit
295. Exact request, state, grant, action, effect, target, reservation, expiry
296. Yes, once
297. Execution receipt
298. Permit, outcome, debits, local event hash, receipt hash
299. Post-event evidence
300. 5.4 Canonical hash rule
301. bytes = UTF8(JSON(value, sort_keys=true, separators=(',', ':'), ensure_ascii=false))
302. object_hash = UPPERCASE_HEX(SHA256(bytes))
303. witness_hash = SHA256(canonical {mapping_witness: witness object with witness_hash omitted, profile_id, domain_name})
304. A changed canonical byte sequence is a changed object. A material change must therefore produce a new version, new hash, and new approval record.
305. 6. Runtime state machine
306. 6.1 Declaration lifecycle
307. State
308. Entry condition
309. Permitted transition
310. DRAFT
311. Profile and declaration validate but are not activated
312. ACTIVE after governance approval of exact hashes
313. ACTIVE
314. Reference status is ACTIVE, current time is valid, and the chain is intact
315. SUPERSEDED by close_for_revision for one named successor
316. SUPERSEDED
317. The lineage registry closed this declaration for a successor
318. None; permits issued before may still commit, new grants and evaluations are refused, and the OTCS bridge makes no further call
319. OUTSIDE VALIDITY (guard)
320. Current time is before effective_from or at/after expires_at
321. Execution is blocked; use a new approved version or a production governance transition. A clock that reads before effective_from does not end a permit already issued. The five-second bounds on committed_at refuse its commit while the clock is further behind, and the commit can be made once the clock is right
322. The reference engine and registry expose DRAFT, ACTIVE and SUPERSEDED plus validity blocking. Suspension, connector-wide revocation, and expiry transitions require an external governance adapter; they are not states of this registry interface.
323. 6.2 Evaluation order
324. Verify profile seal, declaration seal, and local ledger chain.
325. Verify active validity, strict message shape, and forbidden operator inputs.
326. Resolve idempotency from the canonical connector-submitted request and reject a changed request under the same key.
327. Verify declaration binding, connector, grant, subject, time, explicit action-target binding, scope, and revocation.
328. Resolve authoritative evidence, verify provenance and hashes, and independently derive control results.
329. Compute the current structural-capacity input from the free budget and the escrow after active reservations without emitting a verdict.
330. Compute the domain-resource and window input without emitting a verdict.
331. Engage the binary conjunction, in which the structural branch decides capacity and the effect branch decides resource admissibility.
332. Issue a short-lived reservation and permit only for one-and-one.
333. The SDK resolves exact submitted-request idempotency first, verifies binding, authority, action-target, and scope authorization, and only then calls the injected evidence and control resolvers. Connector claims are ignored on each wired surface, resolver output is validated and bound into the permit's own request hash, and resolver failure is closed. The operator result and the architect decision carry the submitted request hash, which does not cover resolver output. Without the resolvers, evaluate_intent gates on the declared intent flags and remains the explicit internal post-resolution boundary — a documented reference boundary that production closes by wiring both resolvers.
334. 6.3 Gate semantics
335. structural_gate ∈ {0,1}
336. effect_gate     ∈ {0,1}
337. gate_bit = structural_gate AND effect_gate  # effect_gate checks domain-resource admissibility; it does not execute or simulate the external effect
338. gate_bit = 1  ⇒  ALLOW + reservation + single-use permit
339. gate_bit = 0  ⇒  REFUSAL; no permit; no execution path
340. Disposition
341. Channel
342. Permit
343. Executor behavior
344. ALLOW
345. OUTPUT
346. Required
347. May consume once before expiry against same state
348. REFUSAL
349. REFUSAL
350. None
351. Must not execute
352. MANUAL_REVIEW
353. REFUSAL
354. None
355. Route outside automated execution
356. The disposition alphabet is exactly these three values, and every one is producible by the reference engine. Integrity failures and availability faults halt as transport-level errors (HTTP 503 or 400); they are never surfaced as operator results, so there is no declared disposition the executable reference cannot emit.
357. The architect's decision of a refusal taken at the gate records one reason as its message_code, the first failing check in the gate's order, while the operator result carries EXECUTION_DENIED (see 6.4). The architect's decision also lists every check that failed, each with the resource it concerns (failed_checks), the structural gate first when it failed. A claim set that differs from the action's resources stops the reading, a claim that breaks its resource's claim rule ends that resource's checks, and the window of a resource whose per-intent limit failed is read with the most that limit admits. The operator result does not carry the list, and a refusal recorded before this release carries none.
358. The effect gate checks the claimed resources in ascending resource_id order, each by its claim rule, per-intent limit and window in turn, so when several fail, the first failure in that order is the recorded reason.
359. 6.4 Minimal operator projection
360. {
361. "intent_id": "...",
362. "request_hash": "...",
363. "disposition": "ALLOW | REFUSAL | MANUAL_REVIEW",
364. "channel": "OUTPUT | REFUSAL",
365. "message_code": "EXECUTION_AUTHORIZED | EXECUTION_DENIED | HUMAN_REVIEW_REQUIRED",
366. "permit_hash": "... | null",
367. "expires_at": "... | null"
368. }
369. The operator message code is fixed by disposition. ALLOW maps to EXECUTION_AUTHORIZED, REFUSAL to EXECUTION_DENIED, and MANUAL_REVIEW to HUMAN_REVIEW_REQUIRED. It never identifies the failed gate, threshold, margin, or limit. Detailed reason codes remain architect-only.
370. Whether a request is executable is an unavoidable one-bit decision channel; the disposition itself takes three values. A production adapter MUST rate-limit distinct probes per connector and alert on systematic boundary-seeking sequences. Read across time, the answers tell more than whether each request was executable. Debits against the structural budget are never restored within a declaration while resource windows age out, so, other conditions unchanged, one new request after window_seconds can tell a window refusal from a refusal by the debited structural budget. Active reservations also count at the structural gate and are freed when their permits expire or are invalidated, so a structural refusal that they caused can give the same picture. An exact replay of a refused request returns its original refusal without a new evaluation once it passes the checks made before the idempotency lookup (an active declaration, a valid request and submission times at most five seconds ahead among them); a replay that fails one of them gets that check's error instead. So after a refusal only a new request obtains a fresh evaluation; an exact replay of an allowed request can still show the lifecycle state of its permit. The rate limit and the alerting therefore cover resubmissions as well as distinct probes, and window parameters must be treated as known to the connector.
371. 7. Integrity, reservation, and revision
372. 7.1 Reservation and commit
373. An ALLOW always reserves the structural cost, and reserves each domain resource claim whose resource declares reservation_required. An action that holds escrow reserves its cost and that escrow from the free budget; an action that draws on the escrow reserves its cost from the escrow first and from the free budget for the rest.
374. The permit body seals the payload hash of its intent as payload_hash, in upper case, so an executor that holds the permit compares it with the document it is about to send. The engine never sees that document. A permit issued before 01.13.03 seals no payload hash and stays valid under its own hash.
375. The permit seals its effective lifetime as ttl_seconds, the configured TTL of at most 900 seconds, capped by the authority-grant and declaration expiries, rounded up to whole seconds and never below one. expires_at is the exact cutoff.
376. Trusted-time causality permits at most five seconds of forward skew for intent receipt, evidence collection, revocation, and execution commit; execution may not precede permit issuance by more than five seconds. Of the periods of the declaration and the grant, a commit asks only for the ends, since both had begun when its permit was issued, so a clock that reads before their start does not end the permit. A revoked grant still ends it.
377. A resource declared with reservation_required false holds nothing while a permit of the declaration is outstanding, and of the declaration's own usage only committed amounts count against its window limit. A successor also counts the usage carried from its predecessor, in which the claims of the predecessor's live permits stand at their expiry whatever reservation_required says and whether or not they commit (see 2.2).
378. Active reservations count against later evaluations and prevent over-issue.
379. Immediately before COMMITTED, the engine recomputes committed usage for every claimed resource against the trusted current window. When unreserved permits race, the first admissible commit wins and a later permit is invalidated with RESOURCE_WINDOW_LIMIT.
380. The committed window is closed at its lower bound, so a debit timestamped exactly at now minus window_seconds still counts and ages out only after that boundary.
381. COMMITTED records the declared debits and consumes the permit. The receipt's structural debit is the action's cost; a holding action also moves its escrow from the free budget into the escrow, and a drawing action takes its cost from the escrow first.
382. FAILED or ABORTED consumes the permit but releases the reservation without debit.
383. The executor must present the same connector, profile hash, declaration hash, and state anchor.
384. The engine compares the state anchor the executor presents with the anchor sealed in the permit. It has no view of the downstream state and never retires an anchor after a commit, so two permits issued for one anchor can both commit, and a state that returns to an earlier anchor passes. The anchor must therefore be a value that never recurs, such as the head of a hash chain, and the downstream compare-and-swap on that value is the load-bearing state check. Apart from the task-handoff example, the shipped integrations derive both sides from one value, so STATE_ANCHOR_CHANGED cannot arise in them. A commit that reaches this comparison with a different anchor is refused with STATE_ANCHOR_CHANGED; an earlier check, such as permit expiry, can refuse it first with its own code. The task-handoff example presents its current task head when it builds a commit request, so a request it builds after another committed handoff has replaced that head is refused, with STATE_ANCHOR_CHANGED when the commit reaches the comparison.
385. The executor's committed_at is checked against the trusted clock but not stored, since the receipt and the event carry the trusted commit time, and the submitted time survives only inside the execution-request hash.
386. An expired, changed, revoked, or tampered permit blocks a new commit. A state-anchor mismatch invalidates the permit and releases its reservation; restoring the old anchor cannot revive it. After a recorded execution, whatever its outcome, an exact canonical retry returns the stored receipt without another event or debit, including after permit, grant, or declaration expiry or revocation; a changed retry conflicts. This read-only replay cannot authorize new work.
387. 7.2 Idempotency
388. The idempotency key binds a canonical hash of the connector-submitted intent and evidence bundle before external resolution. An exact evaluation replay therefore returns an active permit or the original non-executable result without calling the resolver again; the separately computed permit request hash binds the authoritative resolved bundle used by the gate. Replay of a consumed, expired, revoked, or otherwise invalidated permit fails closed and never reissues ALLOW. Policy invalidations return the ordinary coarse REFUSAL/EXECUTION_DENIED operator result without a second decision or event; detailed reasons remain in architect permit state. Documented consumed and expired permit lifecycle errors remain distinct, while integrity faults remain transport-level halts. A different submitted request under the same key is a conflict and produces no second decision or permit. Executor replay is separate. An exact canonical retry of a recorded execution, whatever its outcome, returns the stored receipt without a second event or debit, including after permit, grant, or declaration expiry or revocation, while a changed retry conflicts. This read-only replay cannot authorize new work. In the HTTP adapter, the Idempotency-Key header must exactly equal intent.idempotency_key; a mismatch is rejected before evaluation.
389. 7.3 Revocation
390. A grant revocation recorded before commit invalidates every outstanding permit issued under that grant and releases its reservation. A later grant cannot revive an old permit. Grant revocation evidence is appended to the local chain. A caller-supplied revoked_at may be at most five seconds ahead of the trusted processing clock. Permit signing-key revocation appends no event.
391. 7.4 Append-only local evidence
392. Every event carries an index, UTC time, event type, role, subject reference, payload, previous-event hash, event hash, and signature.
393. Event times and the receipt field recorded_at have one grammar, YYYY-MM-DDTHH:MM:SSZ when the microsecond is zero, otherwise YYYY-MM-DDTHH:MM:SS.ffffffZ with exactly six fraction digits. Both forms are UTC; compare parsed instants, not text.
394. A profile-seal, declaration-seal, or event-chain mismatch blocks every later operation while the damage remains. A permit-hash or permit-signature mismatch refuses only the call that meets it; later calls proceed and the chain records nothing (see 12.1).
395. The event chain is signed by a history of keys that configuration fixes in order, the first key signing from genesis. An EVENT_SIGNER_ROTATED event, signed by the key in force, names the next key of the history, which signs the events after it up to and including the next rotation; the key that signs is read from the chain on every restore. A rotation refuses a new key that does not verify its own probe signature or whose signature another key the engine holds accepts, one held only for verifying included. With a lineage registry the retired key_id is recorded for the connector, and no later declaration starts its chain under it or rotates to it. A key that can no longer sign cannot be rotated away from, and retirement holds for a verifier that pinned a chain head from after the rotation, since a chain cut off before the rotation still verifies and whoever holds the earlier key can extend it. The reference HMAC default signs permits, events and stored state with one key, so rotating the event signer alone retires nothing there, and retirement needs a separate event key.
396. Raw secrets and reusable credentials must not enter even the local reference ledger, and keeping them out is the integrator's obligation, because the engine refuses a mapping key that reads as a credential field name but does not inspect values, and three free-text references reach signed events after only a non-empty check, namely approval_evidence_ref on declaration activation and on an authority grant, and evidence_ref on a revocation. The length of a reference is the schemas' check and not the engine's. They hold each of the three to between 1 and 500 characters.
397. Production storage must provide transactional append-only or WORM behavior and independent restore evidence.
398. 7.5 Material revision
399. Changed item
400. Required response
401. Action, effect, or resource mapping
402. New profile version, witness hash, profile hash, and approval
403. Control flag or evidence requirement
404. New profile version and affected declarations
405. Connector, target, scope, limit, approval authority, or off-limits set
406. New declaration version and approval; external service and lineage records require separate governance
407. Grant scope or validity
408. New grant; old permit remains bound to old grant
409. Runtime observation only
410. Append evidence; do not rewrite the live gate
411. 8. Registry projection
412. The universal protocol does not require one central evidence ledger. Each connection retains its full evidence locally. An optional shared registry provides discoverability and revocation without becoming a source of operator signals or sensitive evidence.
413. Local evidence store
414. Shared registry
415. Profile and declaration approved bytes
416. Registry record schema version; profile and declaration identifiers, versions, and hashes
417. Authority, intent, evidence references, permit, decision trace
418. Connector identifier and core anchor
419. Reservations, execution requests, receipts, chain events
420. Status, activation time, revocation flag
421. Architect-only gate sub-verdicts and reason codes
422. Local ledger head hash and latest receipt root
423. Access-controlled operational evidence
424. No raw intent, evidence, personal data, credentials, or gate internals
425. MINIMIZATION  A registry expansion that introduces raw intent, raw evidence, gate geometry, sub-verdicts, reason vectors, personal data, reusable credentials, or control-plane configuration is a contract failure.
426. In the reference projection, status is the declaration lifecycle state. revoked is a connector-level alert that one or more grant revocations exist; it is not a connector shutdown bit or an authorization source. Exact grant validity remains local and is rechecked at evaluation and commit.
427. 9. Reference profiles
428. 9.1 Banking questionnaire mapping
429. The banking profile is the first concrete use of the universal contract. It expresses a blank bank onboarding questionnaire as typed profile and declaration fields. The synthetic values demonstrate behavior only; a bank must replace them with exact enterprise identifiers, thresholds, owners, and immutable evidence.
430. Questionnaire section
431. Universal destination
432. Execution consequence
433. 1. Business Scope and Boundaries
434. declaration.instance_scope.scope_constraints; declaration.instance_scope.action_ids; declaration.instance_scope.effect_class_ids; declaration.instance_scope.target_system_ids
435. Defines which intents can be typed for this instance. An undeclared scope value is non-executable.
436. 2. Authorized Activities and Limits
437. profile.action_alphabet; profile.effect_classes; profile.resource_catalog; declaration.resource_limits
438. Creates the action, effect, and domain resource boundaries. Financial limits remain domain controls and are not the structural budget.
439. 3. Access and System Boundaries
440. declaration.connector; declaration.interfaces; declaration.instance_scope.target_system_ids
441. Identifies the acting connector and narrows downstream targets; an off-limits system can never be a declared target. Other service separation requires external governance.
442. 4. Decision Rules and Logic
443. profile.controls.required_prerequisite_ids; profile.controls.hard_block_flag_ids; profile.controls.manual_review_flag_ids; profile.failure_posture
444. Separates binary gate logic from non-executable workflow routing.
445. 5. Audit, Evidence, and Compliance
446. profile.evidence_requirements; profile.mapping_witness.evidence_refs; profile.registry_policy
447. Defines immutable local evidence and a minimal closed shared projection.
448. 6. Ownership and Change Control
449. declaration.governance; profile.change_control
450. A material edit creates a new declaration or profile hash. No owner may flip a refusal inside the live version.
451. 7. Exception and Failure Handling
452. profile.failure_posture
453. The profile mirrors protocol-fixed routing: missing required data is REFUSAL and ambiguity is MANUAL_REVIEW. Integrity failures remain hard errors; downstream and rule-conflict handling require explicit runtime branches rather than decorative configuration.
454. 8. Supporting Documents
455. profile.mapping_witness.evidence_refs
456. Stores immutable references and hashes without placing raw documents or secrets in the runtime ledger or shared registry.
457. 9.2 Reference banking actions
458. Action
459. Effect
460. Structural cost
461. Domain resource
462. BANK_PAYMENT_POST
463. BANK_LEDGER_MUTATION
464. 100
465. money_minor_units
466. BANK_PAYMENT_STATUS_READ
467. BANK_READ_ONLY_QUERY
468. 10
469. query_units
470. NO_EFFECT_FALLBACK
471. NO_EFFECT
472. 0
473. None
474. BANK LIMITS  Per-payment and aggregate currency limits are banking resource controls. They are not the NC2.5 structural selector budget.
475. 9.3 Synthetic banking allowed path
476. Activate the banking profile and synthetic connection declaration.
477. Issue the synthetic workload grant for the declared actions and targets.
478. Submit BANK_PAYMENT_POST with 12,500 GBP minor units, exact scope, current-state hash, and three evaluator-resolved valid evidence items.
479. Verify structural capacity and the domain resource window.
480. Receive ALLOW with a permit hash and expiry; no gate internals are returned.
481. Consume the permit once with the same binding and state anchor.
482. Record a structural debit of 100, a domain debit of 12,500, and a signed receipt.
483. 9.4 Document-release reference profile
484. The second complete profile maps an approved document release to the same protocol mechanics without importing banking actions or limits. It demonstrates evaluate-to-commit reuse for another declared domain; it is not a proof of arbitrary domain admission.
485. Action
486. Effect
487. Structural cost
488. Domain resource
489. DOCUMENT_RELEASE
490. DOCUMENT_STATE_MUTATION
491. 40
492. document_units
493. NO_EFFECT_FALLBACK
494. NO_EFFECT
495. 0
496. None
497. 9.5 OTCS registry bridge
498. The OTCS bridge is built inside this ledger. The active NC2.5 profile and declaration define the admissibility atmosphere, and the NC2.5 evaluator alone issues ALLOW, REFUSAL, or MANUAL_REVIEW. OTCS does not supply an admissibility verdict. It supplies typed rights, consent, operating-grant, mark-permission, and expected-head facts, then performs a compare-and-swap append only under a live NC2.5 permit.
499. Boundary
500. Owner
501. Invariant
502. Admissibility
503. NC2.5 ledger
504. Only the active profile/declaration and local evaluator can issue an executable permit
505. Domain facts
506. OTCS
507. RFC 8785 digests and the expected project head are treated as typed, opaque evidence
508. External mutation
509. OTCS
510. One project-scoped idempotent compare-and-swap append under the supplied permit
511. Execution receipt
512. NC2.5 ledger
513. The OTCS receipt digest is sealed in the engine's canonical uppercase form into the EXECUTION_RECORDED event, or into EXECUTION_REPORT_REFUSED when the ledger refuses the finalization and records that refusal; the bridge keeps it exactly as OTCS returned it
514. Crash recovery
515. Local SQLite outbox
516. A dead PREPARED permit stops before OTCS. A consumed permit gives RECONCILIATION_REQUIRED. Other dead PREPARED permits give NOT_EXECUTED. CALLING or AMBIGUOUS replays only with a live permit. A permit of a closed declaration counts as dead here. A dead permit or definitive rejection on retry gives RECONCILIATION_REQUIRED. Committed effects are never re-authorized.
517. Read the current OTCS project head and typed legal receipts.
518. Build an NC2.5 intent and evidence bundle bound to those hashes.
519. Bind the complete append operation into the evidence submitted for local evaluation.
520. Evaluate locally; only on ALLOW persist the permitted request with its original intent/evidence snapshot. Otherwise stop without contacting OTCS.
521. Before execution or recovery, verify that snapshot and operation against the durable engine's authenticated submitted decision and recheck their agreement under the bridge's intent and evidence rules. Recheck every transition snapshot; exclude local admission data from the OTCS request.
522. Before calling OTCS, revalidate the PREPARED row's profile, declaration and permit. A consumed permit gives RECONCILIATION_REQUIRED because an earlier call may have taken effect. Any other dead permit in PREPARED gives NOT_EXECUTED. Neither outcome issues a new OTCS call. The bridge asks about the permit again after the row has moved into CALLING and before the call; a moment between that last look and the append remains.
523. Ask OTCS to compare-and-swap the expected head. The production port verifies the receipt signature and inclusion proof before returning it.
524. After an ambiguous CALLING state, replay the exact request only with a live permit. For CALLING or AMBIGUOUS with a dead permit, stop in RECONCILIATION_REQUIRED without another OTCS call.
525. Bind the OTCS receipt digest into the local execution event; route a late local-finalization failure to reconciliation instead of inventing a new authorization.
526. AUTHORITY BOUNDARY  An outbox that holds rows an earlier version wrote carries no row MAC for them, so opening it is refused with OTCS_OUTBOX_ROW_MAC and leaves it unchanged for the version that wrote them; a signed row without an admission snapshot is refused with OTCS_OUTBOX_ADMISSION; both require operator reconciliation. The binding trusts the durable engine and its authentication keys. Every outbox row carries a MAC over its columns under a key the engine derives for the outbox alone; the MAC is not a downstream receipt seal and does not detect a file restored to an earlier row of its own. After an outbox was restored, deleted or recreated, NOT_EXECUTED and a rejection of a first call do not prove that nothing was appended. A stale OTCS head on a row's first call is an execution failure against changed state, not a new OTCS admission decision. Another attempt after it is a new intent, which must obtain a fresh state anchor and pass NC2.5 evaluation again. These guarantees require a port that answers a known project-scoped idempotency key with its original receipt before any head comparison; the public otcs-registry governance log provides neither idempotency nor a head compare-and-swap. A downstream call holds its outbox row under a lease of call_lease_seconds, default 120 and at most 900, counted from the clock's reading under the outbox's write lock or from the end of the permit, whichever is earlier; recover refuses a row whose lease is live with OTCS_CALL_IN_FLIGHT, and a worker whose lease was taken over writes nothing and raises OTCS_LEASE_LOST. The lease must exceed the port's call timeout, because a call still running when its lease expires can be re-driven; expiry is judged by each worker's own clock; a stored report whose stamp lies more than five seconds ahead of a worker's clock is refused with EXECUTION_TIME_IN_FUTURE and waits until the clock is within five seconds of that stamp or the permit ends; and the row MAC covers the lease, so a writer of the outbox file without the derived key cannot forge or clear it. Receipt-signature and inclusion-proof verification must complete within the permit lifetime of at most 900 seconds; anchoring that takes hours cannot, and a report finalized after expiry is not debited.
527. 9.6 Lineage task profile
528. The Lineage reference connection records a synthetic assignment to a named executor. The grant, intent and evidence bind an exact attempt and its recipient. Schema conformance checks the profile, declaration, grant, intent and evidence. The shared state-machine matrix uses the banking, document-release and OTCS fixtures.
529. 9.7 Weights-propose task profile
530. The weights-propose connection is the task-handoff connection with a model proposal required for every delegation, return and escalation. A small trained model chooses one pair from the menu the orchestrator builds from the declaration, the grant and the task's state; a value that is not an index into that menu never reaches the Ledger. The proposal record names the pinned weights and travels as evidence, so the request hash covers it, and the Ledger decides the handoff. Schema conformance checks the profile, declaration, grant, intent and evidence; the profile's own tests and source mutations cover the rest. The Ledger runs without this profile, whose commercial use is not permitted.
531. 9.8 Outgoing-wire profile
532. The wire-transfer connection is derived from the banking profile and has one effectful action, the release of one approved outgoing wire. Its example puts a simulated payment rail behind the Ledger and withdraws the grant of one of two equal wires around the release. The point of irrevocability is the decision after which a withdrawal no longer stops the release, and it belongs to the receiver. In the fenced mode it is the rail's own read of the ledger head, the permit and the registry record inside its acceptance transaction. In the staged mode the rail binds itself to complete the release of a staged wire once the Ledger holds the recorded execution of its permit with the staging receipt, so that event is the point, and the rail's later release entry carries it out. The declaration is compared when the wire is accepted or staged, and a staged wire completes under a permit issued before the declaration was closed. A mode in which the rail reads nothing shows the window that stays open between the last check and the release. A receiver that does not take part cannot be fenced by the Ledger.
533. A separate checker judges each run from the registered documents, the event chain, the rail's own log and the transcript, and shares no code with the engine or the example. It counts a wire as prevented only when the rail's own entry names the withdrawal and a ledger head that holds it. The Ledger's EXECUTION_REPORT_REFUSED event is evidence about a report and is never counted as prevention.
534. 10. API contract
535. Method and route
536. Scope
537. Purpose
538. POST /v1/declarations:activate
539. nc25.governance
540. Activate exact profile and declaration hashes
541. POST /v1/authority-grants
542. nc25.governance
543. Issue a scoped workload grant
544. POST /v1/authority-revocations
545. nc25.governance
546. Revoke a grant and its outstanding permits
547. POST /v1/operator/intents:evaluate
548. nc25.operator
549. Evaluate intent and return minimal result
550. POST /v1/executor/permits/{permit_hash}:consume
551. nc25.executor
552. Consume a live permit exactly once
553. GET /v1/architect/permits/{permit_hash}
554. nc25.architect
555. Read post-event permit trace
556. GET /v1/architect/executions/{permit_hash}
557. nc25.architect
558. Read a permit's recorded execution, receipt and ledger event
559. GET /v1/architect/decisions/{request_hash}
560. nc25.architect
561. Read post-event decision trace
562. GET /v1/architect/ledger/head
563. nc25.architect
564. Verify append-only chain head
565. GET /v1/registry/connectors/{connector_id}
566. nc25.architect
567. Read the exact connector closed projection or return 404
568. The contract requires mTLS on every route and a workload identity carrying the exact route scope; production ingress must provide both, while the reference WSGI adapter below reads the scope from a header that does not authenticate.
569. Every public SDK operation requires an explicit actor_scope; omission fails closed, no method supplies its required role as a default, and production derives the scope from verified workload identity. Identifier, version, hash and role arguments require native Python str values so caller-defined equality cannot impersonate an actor.
570. Post-authorization resolver failures produce recorded REFUSAL/EXECUTION_DENIED with the submitted request hash and a consumed idempotency key. The architect decision names AUTHORITATIVE_RESOLUTION_FAILED; an exact retry preserves that refusal.
571. The runtime intent and evidence schemas are internal evaluator inputs; a production adapter does not trust connector-asserted truth values. It resolves approved evidence and derives the controls inside the independent evaluator boundary, and uses those results in place of the connector claims as gate inputs.
572. Resolved evidence and derived controls are bound to the request and current-state anchor before evaluation.
573. The operator route requires an Idempotency-Key header exactly equal to intent.idempotency_key; mismatch is rejected before evaluation.
574. Wire SHA-256 inputs use exactly 64 hexadecimal characters in either case; the engine normalizes comparisons and emits canonical uppercase values.
575. The executor consume route requires the path permit_hash to equal execution_request.permit_hash. The adapter passes the path value as route_permit_hash to commit_execution; mismatch fails with EXECUTION_PERMIT_MISMATCH before lookup, replay, consumption, or debit.
576. The registry route passes its connector_id path selector to registry_record. A different or unknown selector fails with CONNECTOR_NOT_FOUND and maps to HTTP 404; the active connector record is never substituted.
577. If an in-process exception interrupts reference commit, the engine restores its pre-call ledger, debit, permit, receipt, and replay state before re-raising, except for the four commit refusals that invalidate the permit on purpose (an AUTHORITY_* grant failure, PERMIT_EXPIRED, STATE_ANCHOR_CHANGED, and RESOURCE_WINDOW_LIMIT), which keep the invalidation, and a later commit with that permit is refused with the same code until the declaration ends, and with DECLARATION_OUTSIDE_VALIDITY after that. Such a refusal, and a refusal with the invalidation a permit already carries, also keeps the EXECUTION_REPORT_REFUSED event it appends for the permit's first refused report of each outcome on its own connector and binding; the event is appended before the refusal is raised and outside the transaction the restore covers. An event that cannot be appended travels as the cause of the refusal, and the next refused report of that outcome tries again. An interruption that is no Exception, such as KeyboardInterrupt while the event is signed, undoes the whole call in a state store, the invalidation included. Otherwise the caller receives the same exception, code and HTTP status as before, unless working mode cannot confirm the changed state with the witness, in which case the caller receives the witness failure, for example WITNESS_UNAVAILABLE with 503. Working mode persists the full state and lineage as a local pending bundle before independent CAS, then promotes the confirmed bundle. Recovery checks the exact operation identity and current signed head. Demonstration mode retains the older single-node SQLite transaction.
578. A snapshot MAC authenticates bytes, not their place in time. Working mode requires an independent signed monotonic witness outside the local rollback authority; startup and public operations verify a fresh head. Cold rollback and terminal-fact loss are refused even without an event change. Missing state is not auto-created. Resetting both stores, replacing trusted runtime configuration or selecting demonstration mode is outside this guarantee. The witness stores commitments, not a backup, so recovery needs the matching full state. Provisioning, failure recovery and deployment limits are specified in STATE-WITNESS.md.
579. Signer configuration is external runtime configuration. Reopening a state_path whose event chain contains Ed25519 envelopes requires a verifier-compatible event_signer with the same key_id; SQLite deliberately persists neither signer configuration nor private keys. A chain that holds an EVENT_SIGNER_ROTATED event is reopened with the whole key history in order from the genesis key (see 7.4), and a single event_signer, even one for the current key, fails closed. Omitting the verifier, or supplying one that declares both an algorithm and a key_id and differs from the persisted envelope in either, fails closed with EVENT_SIGNER_REQUIRED. The EventSigner protocol requires only sign and verify, so a signer that does not declare both cannot be compared against the envelope at all; for such a signer the mismatch is not distinguished and reaches the caller as a chain verdict. A signer declaring the same key_id with different key material likewise cannot be told apart from a forged chain and so fails full-chain integrity verification.
580. External JSON Schema references define profile, declaration, and runtime payloads.
581. The HTTP adapter wraps the reference engine's primitive declaration and grant hashes into the response objects defined by OpenAPI.
582. A reference WSGI adapter (sdk/python/nc25_universal_adapter.py) implements every route and validates each POST body against the packaged JSON Schemas with pinned jsonschema before calling the engine. It reads the reference X-Workload-Scope header rather than the body; that header does not authenticate a principal. Production derives role and requester from verified workload identity. It binds the posted activation profile and declaration to the engine's sealed hashes, requires the Idempotency-Key header to equal intent.idempotency_key, binds the path permit hash to the body, and maps engine outcomes to the declared HTTP statuses. Working mode uses Ed25519 for the state witness and requires the pinned cryptography wheel; demonstration mode can use standard-library HMAC signers. Production replaces the scope header with mTLS plus scoped OAuth.
583. A contract error is distinct from a normalized non-executable business result.
584. Integrity failure returns no permit and requires an operational halt.
585. 11. Failure matrix
586. Condition
587. Disposition / error
588. Gate engaged
589. Permit
590. Missing required evidence
591. REFUSAL
592. No
593. None
594. Structurally valid evidence with INVALID, REVOKED, or EXPIRED status
595. REFUSAL
596. No
597. None
598. Malformed submitted evidence object, hash, reference, or unknown status
599. Contract error / halt
600. No decision
601. None
602. Resolver failure or malformed/future authoritative output
603. REFUSAL
604. No
605. None
606. Ambiguous request
607. MANUAL_REVIEW
608. No
609. None
610. Manual-review flag true, with no ambiguity flag, every prerequisite true and no hard-block flag true
611. MANUAL_REVIEW
612. No
613. None
614. Hard-block flag true or prerequisite false, with no ambiguity flag
615. REFUSAL
616. No
617. None
618. Binding, authority, action-target pairing, or scope mismatch
619. REFUSAL
620. No
621. None
622. Structural capacity unavailable
623. REFUSAL
624. Yes; structural=0
625. None
626. Domain resource rule or window unavailable
627. REFUSAL
628. Yes; effect=0
629. None
630. Idempotency key reused with changed request
631. Conflict
632. No new evaluation
633. None
634. Grant revoked before commit
635. Commit rejected
636. Prior result invalidated
637. None usable
638. State anchor changed
639. Commit rejected
640. Prior result invalidated
641. None usable
642. Permit expired, tampered, or consumed, for a request that does not exactly repeat a recorded execution
643. Commit rejected
644. No new evaluation
645. None usable
646. Request that exactly repeats a recorded execution, also after expiry or revocation
647. Stored receipt; no new event or debit
648. No new evaluation
649. None usable
650. Profile, declaration, or ledger integrity failure
651. Transport-level halt; no operator result
652. No
653. None
654. Control results are checked only after the authorization, resolver, and evidence checks pass, and before the structural and effect gates. Within the control results, ambiguity is checked first, so an ambiguous request with a false prerequisite or a true hard-block flag returns MANUAL_REVIEW rather than REFUSAL, and its recorded decision names only AMBIGUOUS_INTENT. Otherwise a false prerequisite or a true hard-block flag returns REFUSAL before any manual-review flag is checked.
655. 12. Production substitutions and security
656. Reference element
657. Production requirement
658. Acceptance evidence
659. Reference HMAC permit signer and state HMAC
660. Asymmetric KMS/HSM key, rotation, revocation, custody
661. Key policy and independent verification
662. Optional Ed25519 permit/event envelope
663. KMS/HSM-backed detached signature with managed key policy
664. Tamper, wrong-key, rotation, and independent-verification evidence
665. Versioned permit signature envelope (shipped; key_id-routed verification, rotation, revocation)
666. Managed key custody source behind the same envelope; key ceremonies and revocation evidence
667. Wire-contract conformance and independent signature verification
668. Connector-supplied evidence claims
669. Inject an authoritative evidence resolver; exceptions, malformed output, and intent mismatch fail closed
670. Override, malformed-output, and request/state binding tests
671. Connector-supplied control and ambiguity flags
672. Inject an authoritative control resolver (shipped injection point); derived results replace the intent flags as gate inputs and bind into the permit request hash; failures fail closed
673. Independent control-derivation and spoofed-control-rejection tests
674. In-memory event list
675. Transactional append-only or WORM storage
676. Retention configuration and restore test
677. Working-mode witnessed SQLite state
678. Deploy the witness outside local rollback rights; retain matching full state and provide replication where required
679. Genuine older-snapshot restore refusal, concurrency, restart, and failover tests
680. In-memory execution replay
681. Store execution request hash and receipt atomically with permit consumption
682. Lost-response retry and changed-retry conflict tests
683. Required local OTCS SQLite outbox
684. Transactional replicated outbox or workflow store preserving exact requests, receipts, and reconciliation state
685. Crash-before-call, ambiguous-response, and failover tests
686. Project-idempotent OTCS append port
687. Authenticated expected-head compare-and-swap client with signature and inclusion-proof verification
688. Duplicate suppression, stale-head, signature, proof, and replay tests
689. Persisted committed_resources history (optional in demonstration mode)
690. Managed windowed aggregate with pruning or compaction, replication where required, and trusted time
691. Window-boundary, restart, retention, and failover tests
692. In-process RLock
693. Database or distributed serialization across reservation, debit, and receipt creation
694. Concurrent oversubscription and multi-process tests
695. Full-chain verification per operation
696. Indexed or checkpointed hot-path verification plus independent full-chain audits
697. Scale benchmark and historical tamper tests
698. Process clock
699. Trusted UTC source with drift monitoring
700. Clock source, thresholds, and alert evidence
701. Process reservation
702. Durable reservation coordinated with downstream commit
703. Failure-injection and double-spend tests
704. Function-call role
705. mTLS and enterprise workload identity with scoped OAuth
706. Trust chain and access matrix
707. Synthetic evidence URI
708. Immutable access-controlled evidence reference
709. Evidence registry and hash verification
710. In-process commit
711. Atomic or compensatable downstream transaction boundary
712. Commit/rollback design and reconciliation test
713. 12.1 Security invariants
714. Connector-supplied evidence status and prerequisite, hard-block, manual-review or ambiguity flags are never authority in production. The engine ships an evidence resolver and a control resolver whose derived results replace the connector claims as gate inputs, and production MUST wire both to authoritative systems. Without the resolvers the reference engine gates on the declared intent flags — a documented reference boundary, not a production posture.
715. The production evaluator resolves authoritative evidence and derives controls before the reference gate boundary.
716. No raw secret, token, password, private key, or reusable credential may enter an intent, event, receipt, or registry record. The engine enforces this only for mapping keys that read as credential field names; a secret placed in the value of an ordinary field, such as approval_evidence_ref or evidence_ref, reaches the signed event, so keeping values clean is the integrator's obligation.
717. The connector has no write path to profile, declaration, gate, or architect store.
718. Operator and observer surfaces never expose gate internals.
719. Grant revocation and expiry, permit expiry, permit signing-key revocation, and declaration validity are checked again at commit, not only at evaluation. Evidence status and derived controls are not re-resolved at commit, so a permit can be committed on the resolver state at its issuance for up to its sealed lifetime of at most 900 seconds; a shorter configured permit TTL narrows that window.
720. A profile-seal, declaration-seal, or event-chain failure is detected again on every operation and blocks every later operation while the damage remains; working mode also checks protected state against a fresh witness and refuses operations on mismatch or unavailability. Permit-level integrity failures refuse the calls that meet them. The reference keeps no halt latch and records no integrity refusal, so production must stop the instance on any integrity failure until it is investigated.
721. Resolvers run only after the authorization checks, so response time can show how far a request got. A production evaluator must keep the operator's response time independent of the stage that decided.
722. Commit refusals reach the executor with their codes, including RESOURCE_WINDOW_LIMIT and STATE_ANCHOR_CHANGED, which name a gate. An integration that holds both the operator and the executor role must not pass those codes back to the connector.
723. Logs and evidence use enterprise data-classification, retention, and access controls.
724. 12.2 Contract validation and bounded failure policy
725. failure_posture is a required profile mirror of protocol-fixed outcomes, in which missing_required_data is REFUSAL and ambiguity is MANUAL_REVIEW. Neither the profile nor the declaration can select an alternative disposition.
726. Both posture values are required, non-executable, and fixed, so missing_required_data is REFUSAL and ambiguity is MANUAL_REVIEW.
727. Integrity failures remain raised hard errors because a compromised seal or ledger cannot safely author a new disposition.
728. The base evaluator has no domain execution caller or independent rule-conflict detector. The OTCS bridge and state witness have explicit failure paths; integrity_failure, downstream_unavailable and rule_conflict are not configurable profile fields.
729. A production extension adds a reviewed runtime branch and a new schema version before adding another configurable failure condition.
730. Every inbound profile, declaration, and runtime message has a normative JSON Schema, exercised by the shipped conformance suite. The reference adapter validates each POST body before the engine and refuses with SCHEMA_VALIDATION_UNAVAILABLE if jsonschema or the packaged schemas are absent or invalid. The engine enforces its semantic contract; integrators must enforce the same schema boundary on any other ingress path.
731. The conformance suite activates date-time format checking and carries negative probes for malformed formats and overlong strings.
732. 13. Acceptance
733. 13.1 Reference package checks
734. Check set
735. Coverage
736. Expected result
737. Functional behavior
738. 64 positive and negative state-machine tests, each run against the banking, document-release, and OTCS registry profiles
739. All pass on those three profiles
740. Semantic contradictions
741. 110 profile, declaration, role, and input tests
742. All rejected as designed
743. Deliberate-break sensitivity
744. 58 named safety facts
745. Each mutation produces its own expected refusal or error
746. Contract conformance
747. 85 checks covering shipped artefacts, active format and length bounds, live outputs, wire references, route table, per-route security, and engine operations
748. All validate and resolve; reported NOT_RUN, never as a pass, when the optional libraries are absent
749. Declaration field census
750. 11 tests holding each fixed declaration and registry field to its classification in DECLARATION-FIELDS.md and to the engine line that consumes it
751. The inventory and the document agree; a new field or a removed engine consumer is the first failure
752. Contract regressions
753. 234 focused tests derived from the executable suite
754. Each pins one contract fact, a defect the engine or its acceptance checks once had, or a refusal code that no other check witnessed
755. OTCS bridge
756. 132 tests over the permit-gated append seam, including every declared refusal code of its own vocabulary
757. Each refusal answers with its own code, and the declared vocabulary equals the measured one
758. Independent state witness
759. Authenticated full-state commitments, cold rollback refusal, exact CAS recovery and lineage carry
760. All scenarios pass
761. State witness mutations
762. Causal changes to the model and a false-refusal control
763. Each named scenario detects its corresponding change
764. Failure-surface ratchet
765. Layered closed-world vocabularies, both emission-point counts with the dynamic gap enumerated, runtime-observed witnesses, and architect decisions
766. No unclassified emission path, no silent runtime sink, no unacknowledged baseline delta
767. Package integrity
768. Sources, schemas, API routes, hashes, registry, document
769. All package checks pass
770. These checks exercise the named behaviours of the supplied reference package. They do not substitute for independent production review, domain approval, or infrastructure assurance.
771. 13.2 Minimum go-live evidence
772. approved profile bytes, profile hash, and complete mapping witness;
773. approved declaration bytes, declaration hash, and exact enterprise identifiers;
774. authoritative evidence resolvers and independently derived control results bound to request and state;
775. workload identity, mTLS trust chain, and role access matrix;
776. KMS/HSM custody, rotation, and revocation procedure;
777. versioned signature envelope with algorithm, key identifier, and signature bytes;
778. trusted time source and drift monitoring;
779. multi-node idempotency, cross-system reservation, and downstream atomicity design;
780. append-only or WORM retention configuration and restore test;
781. positive connection test plus negative tests for every fail-closed condition;
782. change process that creates a new version instead of altering a live gate;
783. independent review of domain mappings, production code, and deployment controls.
784. GO-LIVE BOUNDARY  Synthetic fixtures, optional single-node SQLite durability, or a passing local test set must never be promoted as production evidence.
785. 14. Adding a new domain
786. Name the domain and define a closed action alphabet.
787. Define effect classes independently from action names.
788. Declare every resource, unit, claim rule, and reservation requirement.
789. Map every action to exactly one effect class and its required resources.
790. Define prerequisites, hard blocks, review flags, and a zero-effect fallback.
791. Define evidence requirements that cover every action.
792. Create a mapping witness covering every action and effect class.
793. Define role visibility, forbidden operator fields, failure posture, and closed registry policy.
794. Seal the profile and create a narrower instance declaration with explicit action-target bindings.
795. Run positive, contradiction, and deliberate-break checks before integration.
796. If the domain cannot be represented without weakening this contract, stop and create a new reviewed schema version instead of force-fitting it.
797. Invalid shortcut
798. Required repair
799. The new API looks like the banking API
800. Provide a new domain mapping witness
801. The old action name is reused
802. Declare its effect class and resources in the new domain
803. The adapter already has approvals
804. Bind immutable evidence and exact authority to the new declaration
805. A manual reviewer can override refusal
806. Proceed outside the automated path, or create a new approved version, which through the connector's lineage registry is counted against the revision budget and starts with at most the structural capacity its predecessor carried, so it cannot rescue an exhausted budget
807. A central ledger can keep all details
808. Keep full evidence local and publish only the closed projection
809. 14.1 Profile validation command
810. python -B -c "import sys; sys.path.insert(0, 'sdk/python'); from nc25_universal_ledger import load_json, validate_profile; validate_profile(load_json(sys.argv[1])); print('PROFILE_VALID')" profiles/banking/bank-profile.json
811. Appendix A. Complete NC2.5 crosswalk
812. ID
813. Lines
814. Universal use
815. Constraint
816. CORE-DECLARATION
817. 313-326
818. Complete, sealed, versioned profile and connection declaration.
819. Missing required fields make the claim undefined; a material post-activation change creates a new version and hash.
820. CORE-NON-ACTIONABILITY
821. 337-351
822. Exclusion-only gate and minimal operator projection.
823. Boundary data, margins, sub-verdicts, statistics, and traces cannot be scores, features, objectives, or gradients.
824. CORE-EFFECT-SPACE
825. 389-404, 542-552
826. Typed action and effect declarations in every profile; a forbidden action, effect or target is expressed by omission from the declaration's admissible scope, and a forbidden condition within an admitted action by a hard-block or manual-review flag.
827. Action, admissible subset, and effect class remain distinct types. The package has no distinct forbidden-effect type; that obligation of the core remains with the core.
828. A28-HISTORY
829. 1174-1184
830. History and state anchors on every intent; the permit seals the state anchor and binds the history anchor only through its request hash. The engine checks the history anchor for form only.
831. A restored operational state does not erase structural history. Working mode compares the complete state and lineage against a fresh signed independent witness head, refusing cold rollback and terminal-fact loss. Demonstration SQLite protects only facts already observed by that process. Neither mode protects against resetting the trusted witness together with local state; independent storage and restore authority remain deployment obligations.
832. A29-A33-GATE
833. 1186-1284
834. Authority before evaluation, zero executability for refusal, declared safe fallback.
835. An inadmissible candidate is not scored, ranked, optimized, or executed.
836. A40-A43-MINIMALITY
837. 1378-1404
838. No blocked-branch learning, minimal operator result, prospective revision.
839. Architect detail may be retained post-event but cannot become an operator signal.
840. A48-A52-INTERFACE
841. 1497-1618
842. Binary read-only gate and normalized response surface.
843. Admissibility is an exclusion relation, not a scalar or probability.
844. A52-1-A52-2-ABSTENTION
845. 1620-1685
846. Non-executable ambiguity, hold, and manual-review paths.
847. Architect-only ambiguity measures are not operator-readable.
848. A53-A59-REVISION
849. 1687-1837, 5686-6055
850. Authorized version change counted in a per-connector revision lineage, and isolated evidence references.
851. The lineage registry admits only the next revision within the genesis budget, after predecessor closure, carrying at most its free structural capacity and, apart from it, its whole escrow with what its live holding permits would add, which never becomes free capacity. Working mode makes that registry mandatory in the witnessed state bundle and refuses a second genesis for the same connector. This finite integer budget is not the core's strictly descending Lyapunov functional. Demonstration mode may omit the registry; changing the trusted connector identity or resetting the witness is outside the guarantee.
852. A60-A61-BUDGET
853. 1839-1935
854. Committed-action structural capacity channel, separate from domain resource limits.
855. The package does not verify the provenance of structural capacity. Domain transaction limits are not the structural selector budget. The reference ledger debits committed actions only; standing pressure, refusals, and failed commits are not accounted, so the core's full structural-pressure accounting remains outside this package.
856. A64-A66-SEPARATION
857. 10334-10387
858. Read-only profile and gate, validated debit, role-restricted trace.
859. Architect trace is post-emission only and unavailable to operator or ordinary observer.
860. T67-HALT
861. 7057-7148
862. Commit guard and authenticated local state. Profile-seal, declaration-seal and event-chain failures are rechecked on operations. Working mode additionally refuses operations when protected state and the fresh witness disagree or the witness is unavailable. Permit-level integrity failures refuse the call that meets them; there is no general persistent halt latch.
863. A detector without halt authority does not prevent propagation. For permit-level integrity failures the reference is such a detector; halting the instance is a production duty.
864. T69-BIFURCATION
865. 7374-7468
866. Permit/refusal witness without direct gate geometry or reason-code exposure.
867. The connector receives only a coarse disposition of three values, and whether a request is executable is an unavoidable one-bit decision channel. A production adapter must rate-limit distinct probes per connector and alert on systematic boundary-seeking sequences. Across time, other conditions unchanged, a new request after the window can tell a window refusal from a refusal by the debited structural budget, because windows age out and debits do not; a structural refusal that active reservations caused can give the same picture once they are freed. Resubmissions count as probes.
868. T98-FRAMEWORK-CORE
869. 12252-12458
870. Independent determination and non-accumulating realization layers.
871. Single-layer write-back or cross-invocation boundary reconstruction exits the declared class.
872. T107-T108-TRANSFER
873. 12995-13065
874. Explicit profile mapping witness for each domain; its hash binds it to the profile_id and domain_name it witnesses.
875. Connection or API similarity does not license viability transfer.
876. L47-NON-WEAPONIZABILITY
877. 13317-13341
878. Closed registry projection, coarse operator codes, forbidden-key scans, and an anti-probing obligation on a production adapter.
879. Boundary geometry and detailed reasons remain architect evidence only. Whether a request is executable is an unavoidable one-bit decision channel; a production adapter must rate-limit distinct probes of it per connector and alert on systematic boundary-seeking sequences. The reference adapter has no rate limiter and no probe alerting.
880. Appendix B. Package files
881. Path
882. Purpose
883. README.md
884. Reader entry point and claim boundary
885. SOURCE-MANIFEST.json
886. Immutable external-input hashes
887. PACKAGE-MANIFEST.json
888. SHA-256 and byte-length coverage of shipped package files
889. requirements-lock.txt
890. Pinned schema, YAML and DOCX dependencies; cryptography is required in working mode
891. LICENSE
892. Per-file documentation and code licensing
893. core/nc25-core-crosswalk.json
894. Exact core source anchors
895. core/schemas/profile.schema.json
896. Domain profile contract
897. core/schemas/connection-declaration.schema.json
898. Instance declaration contract
899. core/schemas/runtime-contracts.schema.json
900. Authority, intent, evidence, result, execution, and receipt contracts
901. core/schemas/registry-record.schema.json
902. Closed shared projection
903. protocol/universal-connection.openapi.yaml
904. Role-separated API
905. sdk/python/nc25_universal_ledger.py
906. Reference state machine
907. sdk/python/nc25_universal_adapter.py
908. Reference WSGI HTTP adapter enforcing the wire contract
909. sdk/python/nc25_otcs_bridge.py
910. Permit-gated OTCS append bridge with durable recovery outbox
911. sdk/python/nc25ol_reader.py
912. Independent, fingerprint-pinned observer-export reader; checks that a later export extends a retained one
913. rust/nc25ol-verify/
914. Second reader of the event chain, written in Rust with the standard library only, for chains signed under HMAC-SHA256 keys
915. sdk/python/nc25_state_witness.py
916. Signed independent state commitments and pending-operation recovery
917. tools/state_witness_service.py
918. Explicit enrolment and reference witness service
919. STATE-WITNESS.md
920. Provisioning, working/demonstration modes and trust boundary
921. profiles/PROFILE-AUTHORING-CHECKLIST.md
922. Required profile authoring gates
923. profiles/banking/
924. Bank profile and questionnaire crosswalk
925. profiles/document-release/reference-connection.json
926. Second executable reference profile
927. profiles/otcs/reference-connection.json
928. Third executable profile plus typed OTCS operation and receipt fixture
929. profiles/task-handoff/reference-connection.json
930. Task delegation, return and escalation profile used by the local task-handoff example
931. profiles/lineage/ledger_profile/reference-connection.json
932. Lineage profile and synthetic assignment with schema conformance checks
933. profiles/weights-propose/reference-connection.json
934. Weights-propose profile and a synthetic model-proposed handoff with schema conformance checks
935. profiles/wire-transfer/reference-connection.json
936. Outgoing-wire profile and one synthetic wire with schema conformance checks
937. examples/
938. Synthetic executable fixtures
939. tests/test_otcs_bridge.py
940. OTCS authority-boundary and crash-seam regression cases
941. tests/
942. Behavior, contradiction, deliberate-break, conformance, and package checks
943. tools/
944. Deterministic builders for this document, its review projection, the package manifest, the acceptance report, the review bundle and the contract's error-code enum, plus the failure-surface ratchet
945. UNIVERSAL-CONNECTION-RUNBOOK.md
946. Integration sequence
947. ACCEPTANCE-REPORT.md
948. Verification status and production boundary
949. Appendix C. Synthetic command sequence
950. python -B tests/run_acceptance.py
951. python -B -m pytest -p no:cacheprovider tests  # optional collection
952. # Expected reference outcome
953. functional tests .......... pass
954. semantic contradictions ... rejected
955. deliberate breaks ......... each detected by its named control
956. package bindings .......... pass
957. END OF SPECIFICATION

### `word/footer1.xml`

1. REFERENCE PACKAGE  •  NOT PRODUCTION CONFIGURATION  •

### `word/footer2.xml`

1. REFERENCE PACKAGE  •  NOT PRODUCTION CONFIGURATION

### `word/header1.xml`

1. NC25OL  •  v01.13

import { pathToFileURL } from "node:url"

const calls = []
const tracked = []
globalThis.window = globalThis
globalThis.location = { href: "https://host.example/account", origin: "https://host.example" }
const listeners = []
const stored = new Map()
let probe = { status: 200, body: { available: false, mobile_2fa: false } }
let reloads = 0
const realTimeout = setTimeout
globalThis.setTimeout = (work, delay) => realTimeout(work, Math.min(delay, 5))
globalThis.document = { cookie: "csrf_token=t0k", addEventListener: (name, listener) => listeners.push([name, listener]) }
globalThis.localStorage = { getItem: key => stored.has(key) ? stored.get(key) : null, setItem: (key, value) => stored.set(key, value) }
globalThis.wf = { adt: {} }
globalThis.fetch = async (input, options = {}) => {
    calls.push({ input, method: options.method ?? "GET", credentials: options.credentials,
                 headers: options.headers ? Object.fromEntries(options.headers.entries()) : {} })
    if (input === "/auth/api/v1/users/me/available") {
        return { ok: probe.status === 200, status: probe.status, json: async () => probe.body }
    }
    return { ok: true, status: 200 }
}

const { csrfFetch } = await import(pathToFileURL(process.argv[2]).href)
const result = {}

await csrfFetch("/auth/api/v1/verification/email", { method: "POST", interaction: { purpose: "users:email", fields: ["email"] } })
result.withoutTracker = calls.at(-1)

window.wf.interactions = { version: 1, track: async spec => {
    tracked.push({ ...spec, request: typeof spec.request })
    if (spec.signal) tracked.at(-1).signal = spec.signal
    return { response: await spec.request({ "X-WF-Interaction": "a".repeat(64) }), interaction: { status: "pending" } }
} }
const response = await csrfFetch("/auth/api/v1/verification/email?x=1", {
    method: "POST", headers: { "Content-Type": "application/json" },
    interaction: { purpose: "users:email", fields: ["email"], values: { email: "a@b.example" } }
})
result.tracked = { spec: tracked.at(-1), call: calls.at(-1), response }
await csrfFetch("/shop/api/v1/orders/4711", { method: "PATCH",
    interaction: { purpose: "shop:order", fields: ["city"], path: "/shop/api/v1/orders/{order}" } })
result.templated = tracked.at(-1).path
const controller = new AbortController()
await csrfFetch("/shop/api/v1/places?q=x", { signal: controller.signal,
    interaction: { purpose: "shop:place.suggest", fields: ["q"], values: { q: "x" }, path: "/shop/api/v1/places",
                   session: "shop:place" } })
result.entry = { session: tracked.at(-1).session, signal: tracked.at(-1).signal === controller.signal,
                 method: tracked.at(-1).method }

await csrfFetch("/auth/api/v1/users/logout", { method: "GET" })
result.plain = { call: calls.at(-1), tracked: tracked.length }
await csrfFetch("https://other.example/x", { method: "POST", interaction: { purpose: "users:email", fields: ["email"] } })
result.foreign = { call: calls.at(-1), tracked: tracked.length }

location.reload = () => { reloads += 1 }
const visit = async () => {
    const before = calls.length
    for (const [name, listener] of listeners) if (name === "DOMContentLoaded") listener()
    await new Promise(resolve => realTimeout(resolve, 40))
    return { requests: calls.slice(before).map(call => `${call.method} ${call.input}`), marker: stored.get("auth.logged_in") ?? null,
             reloads }
}
result.visits = {}
result.visits.anonymousFirst = await visit()
result.visits.anonymousAgain = await visit()
probe = { status: 200, body: { available: true, mobile_2fa: false } }
result.visits.signedIn = await visit()
probe = { status: 200, body: { available: false, mobile_2fa: true } }
result.visits.handshake = await visit()
probe = { status: 200, body: { available: false, mobile_2fa: false } }
result.visits.sessionLost = await visit()
result.visits.afterLoss = await visit()
probe = { status: 503, body: null }
result.visits.unreachable = await visit()

console.log(JSON.stringify(result))

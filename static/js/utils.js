
export function getCookie(name) {
    const cookies = document.cookie.split("; ")

    for (let cookie of cookies) {
        const [key, value] = cookie.split("=")
        if (key === name) {
            return decodeURIComponent(value)
        }
    }

    return null
}

export function csrfFetch(input, init = {}) {
    const headers = new Headers(init.headers)
    headers.set("X-CSRF-Token", getCookie("csrf_token") || "")

    const { interaction, ...options } = init
    const request = extra => {
        const merged = new Headers(headers)
        for (const [key, value] of Object.entries(extra)) merged.set(key, value)
        return fetch(input, { credentials: "include", ...options, headers: merged })
    }
    const track = window.wf?.interactions?.track
    if (!interaction?.fields?.length || !track) return request({})
    if (new URL(input, location.href).origin !== location.origin) return request({})
    return track({ purpose: interaction.purpose, fields: interaction.fields, values: interaction.values,
                   method: options.method || "GET", path: interaction.path ?? null,
                   session: interaction.session ?? null, signal: options.signal ?? null, request })
        .then(result => result.response)
}

function autoLogout() {
    fetch("/auth/api/v1/users/me/available", { credentials: "include", cache: "no-store" })
        .then(r => r.ok ? r.json() : null)
        .then(state => {
            if (!state || typeof state.available !== "boolean") return
            if (state.available) return localStorage.setItem("auth.logged_in", "1")
            if (state.mobile_2fa) return
            const known = localStorage.getItem("auth.logged_in")
            localStorage.setItem("auth.logged_in", "0")
            if (known !== "1") return
            fetch("/auth/api/v1/users/logout", { credentials: "include" }).catch(() => null)
            setTimeout(() => window.location.reload(), 1000)
        }).catch(() => null)
}

window.wf.adt.auth = {
    getCookie,
    csrfFetch
}

document.addEventListener("DOMContentLoaded", autoLogout)
const scriptUrl = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
let loadingTurnstile

export function loadTurnstile() {
    if (window.turnstile) return Promise.resolve(window.turnstile)

    loadingTurnstile ??= new Promise((resolve, reject) => {
        const script = document.createElement('script')
        script.src = scriptUrl
        script.onload = () => {
            if (window.turnstile) resolve(window.turnstile)
            else reject(new Error('Turnstile did not initialize'))
        }
        script.onerror = () => {
            script.remove()
            reject(new Error('Could not load Turnstile'))
        }
        document.head.append(script)
    }).catch((error) => {
        loadingTurnstile = undefined
        throw error
    })

    return loadingTurnstile
}

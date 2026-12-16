
const DEPLOYED_BACKEND = 'https://cybershield-ai-5uq2.onrender.com'

export const BACKEND_ORIGIN = (import.meta.env.VITE_API_BASE ?? (import.meta.env.DEV ? '' : DEPLOYED_BACKEND)).replace(/\/+$/, '')
export const API_BASE = `${BACKEND_ORIGIN}/api`

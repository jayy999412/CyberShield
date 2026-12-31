const raw=process.env.VITE_API_URL
if(!raw||!raw.startsWith('https://')||new URL(raw).origin!==raw)throw Error('Set VITE_API_URL to the exact HTTPS service origin')

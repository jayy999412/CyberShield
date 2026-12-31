// Never include supplied values in configuration errors.
export function cloudSecrets(env: NodeJS.ProcessEnv) {
  const secret = env.JWT_SECRET
  const setup = env.ADMIN_SETUP_CODE
  const valid = (s: string | undefined): s is string =>
    !!s && /^[!-~]+$/.test(s) && new Set(s).size >= 10 && !/^(?:change[-_]?me|replace[-_]?me|<)/i.test(s)
  if (!valid(secret) || secret.length < 48) throw Error('Use a random JWT_SECRET of at least 48 characters')
  if (!valid(setup) || setup.length < 32 || setup.length > 128) throw Error('Use a random ADMIN_SETUP_CODE of 32 to 128 characters')
  const key = secret.toLowerCase()
  const code = setup.toLowerCase()
  if (key.includes(code) || code.includes(key)) throw Error('Generate independent signing and setup secrets')
  return {secret, setup}
}

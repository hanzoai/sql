// Hanzo SQL — tenant provisioning helper (pg-wire path).
//
// Declarative provisioning is the operator: one `ManagedDatabase`/`SQL` CR per
// tenant reconciles to a pglite pod + PVC + ZT endpoint `<tenant>.sql.zt:5432`.
// This helper is the imperative dev/CI counterpart and the DATABASE_URL emitter
// the operator status would otherwise carry: it pre-initialises a tenant's data
// directory and prints the connection string a consumer receives.
//
//   bun run provision.ts <tenant> [--data /data] [--svc <tenant>.sql.zt] [--port 5432]
import { PGlite } from '@electric-sql/pglite'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'

const args = process.argv.slice(2)
const tenant = args[0]
if (!tenant || tenant.startsWith('--')) {
  console.error('usage: bun run provision.ts <tenant> [--data DIR] [--svc HOST] [--port N]')
  process.exit(2)
}
const opt = (name: string, def: string): string => {
  const i = args.indexOf(name)
  return i >= 0 && args[i + 1] ? args[i + 1] : def
}
const dataRoot = opt('--data', '/data')
const svc = opt('--svc', `${tenant}.sql.zt`)
const port = opt('--port', '5432')

const dir = join(dataRoot, tenant)
mkdirSync(dir, { recursive: true })
const db = await PGlite.create(dir)
await db.waitReady
await db.close()

// pglite runs a single superuser role `postgres`, no password (auth is network
// isolation + one-tenant-per-endpoint). Prisma needs `?schema=public`.
const url = `postgresql://postgres@${svc}:${port}/postgres?schema=public`
console.log(url)

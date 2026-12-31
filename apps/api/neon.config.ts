import {defineConfig} from 'prisma/config'
import {neonUrl} from './src/neon'
export default defineConfig({
 schema:'neon/schema.prisma',
 migrations:{path:'neon/migrations'},
 datasource:{url:neonUrl(process.env.CYBERSHIELD_DATABASE_URL)}
})

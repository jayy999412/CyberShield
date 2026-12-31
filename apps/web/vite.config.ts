import {defineConfig} from 'vite'
import {fileURLToPath} from 'node:url'
import react from '@vitejs/plugin-react'
import tailwind from '@tailwindcss/vite'
export default defineConfig({resolve:{alias:{'@':fileURLToPath(new URL('./src',import.meta.url))}},plugins:[react(),tailwind()],server:{host:'127.0.0.1',port:5178,strictPort:true,fs:{strict:true,allow:[process.cwd(),'../../node_modules'],deny:['.env','.env.*','*.{crt,pem,key,db}','**/.git/**']}}})
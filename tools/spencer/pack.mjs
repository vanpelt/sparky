// Produce a single offline page from the same files served by GitHub Pages.
import {readFileSync,writeFileSync} from 'node:fs'
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8')
const html=read('index.html')
 .replace('<link rel="stylesheet" href="style.css">',()=>'<style>\n'+read('style.css')+'</style>')
 .replace(/<script src="([a-z]+\.js)"><\/script>/g,(_,file)=>'<script>\n'+read(file)+'</script>')
writeFileSync(process.argv[2]||'Spencer-Iowa.html',html)

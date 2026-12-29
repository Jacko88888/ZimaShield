const fs = require('node:fs')
const assert = require('node:assert/strict')
const html = fs.readFileSync(__dirname + '/../demo/index.html', 'utf8')
assert.match(html, /default-src 'none'/)
assert.doesNotMatch(html, /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b|https?:\/\/(?!www.w3.org)|192\.168\.|PRIVATE KEY|\/DATA\//i)
const stub = () => ({children:[], dataset:{},addEventListener(){},classList:{toggle(){}}})
const document = {body:stub(),querySelector:stub}
const script = html.split('<script>')[1].split('</script>')[0]
new Function('document','assert',script + `
assert.equal((main.innerHTML.match(/class="card"/g)||[]).length,6)
for(let i=0;i<9;i++){
 show(i)
 assert.ok(main.innerHTML.includes('<h1>'), 'missing heading in view '+i)
 assert.ok(!main.innerHTML.includes('undefined'))
}
for(let i=0;i<6;i++)show(4,i)
`)(document,assert)
console.log('Passed offline checks, 9 views and 6 notification filters')

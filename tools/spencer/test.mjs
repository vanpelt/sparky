// Run with node --test test.mjs. Exercise the standalone page's scripts without
// a browser, including a simulated tab refresh and storage-disabled mode.
import {readFileSync} from 'node:fs'
import {runInContext,createContext} from 'node:vm'
import assert from 'node:assert/strict'
import test from 'node:test'

const read=name=>readFileSync(new URL(name,import.meta.url),'utf8')
const scripts=[...read('index.html').matchAll(/<script src="(.*?)">/g)].map(m=>read(m[1]))
function boot(storage=new Map(),reduced=false,device={}){
 const elements={},listeners={}
 const gradient=()=>({addColorStop(){}})
 const context=new Proxy({createImageData:(w,h)=>({data:new Uint8ClampedArray(w*h*4)}),createRadialGradient:gradient,createLinearGradient:gradient},
  {get:(o,k)=>o[k]??(()=>{})})
 class Element{
  children=[];style={};previousElementSibling={}
  append(x){this.children.push(x)}
  replaceChildren(){this.children=[]}
  setAttribute(k,v){this[k]=String(v)}
  getContext(k){return k==='2d'?context:null}
  setPointerCapture(){}
  addEventListener(){}
 }
 const dom=id=>elements[id]??=new Element()
 const env=createContext({
  document:{getElementById:dom,createElement:()=>new Element(),addEventListener(){}},
  sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v)},
  innerWidth:1280,innerHeight:720,devicePixelRatio:1,
  performance:{now:()=>0},Path2D:class{},matchMedia:()=>({matches:reduced,addEventListener:(k,f)=>listeners.preference=f}),
  removeEventListener:k=>delete listeners[k],...device,
  addEventListener:(k,f)=>listeners[k]=f,requestAnimationFrame:f=>env.next=f
 })
 for(const [id,value] of Object.entries({wind:40,cloud:62,pan:0,zoom:100}))dom(id).value=value
 const run=code=>runInContext(code,env)
 scripts.forEach(run)
 let wall=0
 function frame(){env.next(wall+=100)}
 function day(v){dom('date').value=v;dom('date').onchange()}
 return {dom,run,frame,day,click:id=>dom(id).onclick(),listeners}
}
test('Drift follows a 32-second circle at rest and adds to mouse and touch input',()=>{
 const {run,frame,click,dom}=boot()
 click('play')
 assert.equal(dom('drift').previousElementSibling.value,'20%')
 const near=(v,n)=>assert(Math.abs(v-n)<.01,v+' vs '+n)
 for(const [x,y] of [[8,0],[0,-8],[-8,0],[0,8]]){
  for(let i=0;i<80;i++)frame()
  near(run('a.x'),x);near(run('a.y'),y)
 }
 assert.equal(run('a.minute'),1005)
 run("view.onpointermove({pointerType:'mouse',clientX:960,clientY:360})")
 for(let i=0;i<80;i++)frame()
 near(run('a.x'),14)
 run(`view.onpointerdown({pointerId:1,clientX:700,clientY:360})
      view.onpointermove({pointerId:1,pointerType:'touch',clientX:640,clientY:360})
      view.onlostpointercapture()`)
 for(let i=0;i<80;i++)frame()
 near(run('a.x'),39.75);near(run('a.y'),-8)
 dom('drift').value=0;dom('drift').oninput()
 for(let i=0;i<80;i++)frame()
 near(run('a.x'),39.75);near(run('a.y'),0)
 assert.equal(dom('drift').previousElementSibling.value,'Off')
})
test('Drift respects zoom, restored settings and live reduced-motion changes',()=>{
 const store=new Map(),p=boot(store)
 p.dom('drift').value=75;p.dom('zoom').value=200;p.dom('zoom').oninput()
 p.listeners.pagehide()
 const {listeners,frame,dom,run,click}=boot(store)
 frame()
 assert.equal(+dom('drift').value,75)
 assert(Math.abs(run('Math.hypot(a.x,a.y)')-15)<.001)
 listeners.preference({matches:true});frame()
 assert(dom('drift').disabled)
 assert(run('a.x===0 && a.y===0'))
 listeners.preference({matches:false});frame()
 assert(run('a.y>0 && a.y<15'))
 dom('motion').checked=false;dom('motion').oninput();frame()
 assert(run('a.x===0 && a.y===0'))
 click('reset');assert.equal(+dom('drift').value,20)
 const quiet=boot(store,true)
 quiet.frame()
 assert(quiet.dom('drift').disabled && quiet.run('!a.x && !a.y'))
})
test('Tilt waits for consent, calibrates upright, wraps north and adapts to landscape',async()=>{
 let requests=0
 const device={navigator:{maxTouchPoints:5},screen:{orientation:{angle:0}},
  DeviceOrientationEvent:{requestPermission:async()=>{requests++;return 'granted'}},
  setTimeout:()=>1,clearTimeout(){}}
 const {run,dom,click,listeners,frame}=boot(new Map(),false,device)
 assert.equal(requests,0);assert(!listeners.deviceorientation)
 const tilt=dom('tilt')
 tilt.checked=true;await tilt.onchange()
 assert.equal(requests,1)
 const turn=(alpha,beta=90,gamma=0)=>listeners.deviceorientation({alpha,beta,gamma})
 turn(null,null,null);turn(359)
 assert(run('!tiltX && !tiltY'))
 turn(1);assert(run('tiltX < -4 && tiltX > -5'))
 frame();assert(run('a.x<0 && a.y>7'))
 click('calibrate');turn(1);turn(1,100)
 assert(run('tiltY < -10 && Math.abs(tiltX)<.01'))
 device.screen.orientation.angle=90
 turn(40,0,-90);assert(run('Math.abs(tiltX)+Math.abs(tiltY)<.01'))
 turn(50,0,-90);assert(run('tiltX < -15 && Math.abs(tiltY)<.01'))
 tilt.checked=false;await tilt.onchange()
 assert(!listeners.deviceorientation && run('!tiltX && !tiltY'))
})
test('Denied or missing motion readings leave drag available and release the listener',async()=>{
 let timeout
 const device={navigator:{maxTouchPoints:1},DeviceOrientationEvent:{requestPermission:async()=>'denied'},
  setTimeout:f=>{timeout=f;return 1},clearTimeout(){}}
 const {dom,listeners}=boot(new Map(),false,device)
 const tilt=dom('tilt')
 tilt.checked=true;await tilt.onchange()
 assert(!tilt.checked && !listeners.deviceorientation)
 assert.match(dom('tiltStatus').textContent,/denied/)
 delete device.DeviceOrientationEvent.requestPermission
 tilt.checked=true;await tilt.onchange()
 assert(listeners.deviceorientation)
 timeout()
 assert(!tilt.checked && !listeners.deviceorientation)
 assert.match(dom('tiltStatus').textContent,/No motion/)
})
test('Spencer clock, local midnight and leap days',()=>{
 const {run,frame,day,click}=boot()
 assert.equal(run("Almanac.iso(Almanac.now(new Date('2027-01-01T05:00:00Z')).date)"),'2026-12-31')
 assert.equal(run("Almanac.now(new Date('2027-07-04T05:00:00Z')).minute"),0)
 assert.equal(run('playing && !audible'),true)
 click('day')
 for(const [from,to,flip] of [['2026-12-31','2027-01-01',false],['2028-02-28','2028-02-29',false],['2028-02-29','2028-03-01',true]]){
  day(from);run('seek(1439)');const crop=run('corn')
  click('play');frame()
  assert.equal(run('Almanac.iso(date)'),to)
  assert.equal(run('corn'),flip?!crop:crop)
 }
})
test('First sunset and reset start in 1988, while Now uses Spencer local time',()=>{
 const {run,click,dom}=boot()
 assert.equal(dom('date').value,'1988-12-01')
 assert(run('a.minute===1005 && a.season===3 && playing && !audible'))
 run("Almanac.now=()=>({date:new Date('2026-08-23'),minute:502})")
 click('today')
 assert.equal(dom('date').value,'2026-08-23')
 assert(run('a.minute===502 && !year'))
 click('day');click('reset')
 assert.equal(dom('date').value,'1988-12-01')
 assert(run('mode==="week" && rate===8 && playing && !year && a.minute===1005'))
})
test('Speed run starts today and never goes backwards to July 4',()=>{
 const {run,frame,click,dom}=boot(new Map(),true)
 assert.match(read('index.html'),/>Speed run from now<\/button>/)
 for(const day of ['07-02','07-06','08-25']){
  run("Almanac.now=()=>({date:new Date('2026-"+day+"'),minute:600})")
  click('year')
  assert.equal(dom('date').value,'2026-'+day)
  assert(run('year && playing && yearSeconds===0'))
  run('yearSeconds=8');frame()
  assert.equal(dom('date').value,day==='07-02'?'2026-07-04':'2026-09-26')
 }
})
test('Speed run shows each stop and swaps crops exactly once per lap',()=>{
 const {run,frame,click}=boot(new Map(),true)
 run("Almanac.now=()=>({date:new Date('2026-09-30'),minute:600})")
 click('year');click('corn')
 for(let lap=0;lap<2;lap++){
  for(const [index,flip] of [[4,false],[5,false],[0,true],[1,true],[2,true],[3,true]]){
   run('yearSeconds=16');frame()
   assert.equal(run('stop'),index)
   assert.equal(run('corn'),lap===0?!flip:flip)
   if(index===2)assert.equal(run('a.scene.fourth && a.minute===1335'),true)
  }
 }
})
test('Settings, rate, animated friends and refresh',()=>{
 const storage=new Map()
 const {run,frame,day,click,dom,listeners}=boot(storage)
 click('day');day('2026-07-04');click('fourth');click('white');click('soy');click('faster')
 click('play');frame()
 assert.equal(run('a.minute'),1347)
 run('audible=true');listeners.pagehide()
 const again=boot(storage)
 assert.equal(again.run("playing && !audible && mode==='day' && rate===2 && !corn && !blue && a.minute===1347 && a.scene.fourth"),true)
 click('harvest');frame()
 assert.equal(run('a.scene.grazing'),true)
 for(let i=0;i<15;i++)click('slower')
 assert.equal(run('rate'),.125)
 assert.equal(dom('slower').disabled,true)
})
test('Private browsing and unavailable storage do not stop playback',()=>{
 const {frame,run}=boot(null)
 frame()
 assert.equal(run('playing && !audible'),true)
})
test('The emoji shortcuts close settings and bring both pets out during pause',()=>{
 const {run,click,dom}=boot()
 click('play')
 const html=read('index.html')
 for(const [pet,emoji] of [['smokey','🐱'],['coco','🐶']]){
  assert.match(html,new RegExp('id="'+pet+'"[^>]*aria-label="[^"]+"[^>]*>'+emoji+'</button>'))
  click('settings');click(pet)
  assert.equal(dom('panel').hidden,true)
  assert(run('!playing && Yard.tick(0)'))
  if(pet==='coco')assert.equal(run('Yard.snapshot().trick'),0)
  run('Yard.tick(10)')
  assert(!run('Yard.tick(0)'))
 }
 click('coco')
 assert.equal(run('Yard.snapshot().trick'),1)
})
test('Only the new pet cues work and each requested CoCo visit has a different trick',()=>{
 const {run,frame,listeners}=boot()
 const type=word=>{for(const key of word)listeners.keydown({key,target:{tagName:'BODY'}})}
 run('play(false);Yard.reset()')
 type('meow')
 assert.equal(run('Yard.tick(0)'),false)
 type('SmOkEy')
 assert.equal(run('Yard.tick(0)'),true)
 run('Yard.tick(9.6)')
 assert.equal(run('Yard.tick(0)'),false)
 const tricks=new Set()
 for(let i=0;i<4;i++){
  type('CoCo')
  tricks.add(run('Yard.snapshot().trick'))
  for(let j=0;j<12;j++)frame()
  assert.equal(run('Yard.tap(1058,570)'),true)
  run('Yard.tick(7)')
  assert.equal(run('Yard.tap(1058,570)'),false)
 }
 assert.equal(tricks.size,4)
})
test('One automatic visit per season even across reloads and January 1',()=>{
 const store=new Map()
 let page=boot(store)
 const pass=(p,day)=>{
  p.day(day)
  for(let i=0;i<210;i++)p.frame()
  return p.run('Yard.snapshot().trick')
 }
 const first=pass(page,'2026-12-22')
 assert.equal(first,0)
 assert.equal(page.run('Yard.tap(1058,570)'),false)
 page.listeners.pagehide()
 page=boot(store)
 assert.equal(pass(page,'2027-01-09'),first)
 assert.equal(pass(page,'2027-03-22'),1)
 assert.equal(pass(page,'2027-04-12'),1)
 assert.equal(pass(page,'2027-06-25'),2)
 assert.equal(pass(page,'2027-07-04'),2)
 assert.equal(pass(page,'2027-09-22'),3)
 assert.equal(pass(page,'2027-11-09'),3)
 assert.equal(pass(page,'2027-12-22'),0)
})
test('A flight starts at four hours of daylight playback and skips the night',()=>{
 const {run}=boot()
 run("Yard.restore({visited:['2026-2']});date=new Date('2026-09-23');a.season=2")
 const visit=(dt,day,playing=true)=>run('Yard.schedule('+dt+',date,a,{delta:'+day+'},1,'+playing+');Yard.tick(0)')
 assert.equal(visit(15.5,200),false)
 assert.equal(visit(17,100,false),false)
 assert.equal(visit(.5,100),true)
 run('Yard.tick(3.6)')
 assert.equal(visit(16,-80),false)
 assert.equal(visit(16,30),true)
})
test('Alcyone follows the western sky on Central standard and daylight time',()=>{
 const {run}=boot()
 // Reference values from the USNO midnight-GMST + UT and alt/az equations.
 for(const [d,minute,alt,az] of [
  ['2026-12-21',1320,70.99,175.25],['2026-12-22',120,38.92,267.99],
  ['2027-02-15',1320,42.54,264.39],['2027-02-15',1380,31.58,274.77],
  ['2027-03-20',1320,29.80,276.33],['2027-08-21',240,46.54,99.93]
 ]){
  const s=run('Almanac.nightSky(new Date("'+d+'"),'+minute+').stars[0]')
  assert(Math.abs(s.alt-alt)<.03 && Math.abs(s.az-az)<.03)
 }
})
test('The Seven Sisters are faint, drift down to the right and stay out of the eastern sky',()=>{
 const {run}=boot()
 const stars=(d,m,aspect=1.6)=>run('Almanac.sisters(new Date("'+d+'"),'+m+',-180,'+aspect+')')
 for(const aspect of [1.6,393/852]){
  const before=stars('2027-02-15',1320,aspect),after=stars('2027-02-15',1380,aspect)
  for(let i=0;i<21;i+=3){
   assert(before[i]<.5 && after[i]>.5)
   assert(before[i+1]<after[i+1])
   assert(before[i+2]>0 && before[i+2]<.59)
  }
 }
 assert(stars('2026-12-22',120)[2]>.45)
 assert(stars('2026-12-21',1320).every(x=>x===0))
 assert(stars('2027-08-21',240).every(x=>x===0))
 assert(stars('2027-02-15',720).every(x=>x===0))
 // Check daylight independently of the painted sky and every summer night.
 assert(run(`(()=>{
  for(let day=Date.UTC(2027,4,1);day<Date.UTC(2027,9,1);day+=86400000){
   for(let minute=0;minute<1440;minute+=30){
    if(Almanac.sisters(new Date(day),minute,-180,1.8)[2]>.01)return false
   }
  }
  return true
 })()`))
})
test('July rockets and their glow are behind all four terrain layers, never on the foreground canvas',()=>{
 const {run,click,frame,dom}=boot()
 click('fourth')
 const draws=[],ctx=dom('view').getContext('2d')
 ctx.drawImage=layer=>draws.push(layer)
 frame()
 const layer=run('Yard.sky(a,width,height,1)')
 assert.equal(draws.length,5)
 assert.equal(draws[0],layer)
 assert.equal(layer.height,Math.ceil(.66*720))
 assert(run('Yard.sky({...a,minute:720},393,852,2)===null'))
 assert.equal(run(`(()=>{
  const spy=document.createElement('canvas').getContext('2d')
  let sparks=0
  spy.ellipse=()=>sparks++
  Yard.paint(spy,a,{exposure:.1,delta:-130},393,852)
  return sparks
 })()`),0)
})
test('The kitchen window pass happens at most once across the same winter, including reloads',()=>{
 const storage=new Map()
 const page=boot(storage)
 page.day('2026-12-20')
 page.run("Yard.restore({visited:['2026-3']})")
 function cross(p){
  return p.run(`(()=>{
   const canvas=document.createElement('canvas').getContext('2d')
   let largest=0
   canvas.scale=(x,y)=>{largest=Math.max(largest,y)}
   const light={delta:110,exposure:1}
   Yard.schedule(16,date,a,light,1,true)
   Yard.tick(2.62);Yard.paint(canvas,a,light,1280,720)
   Yard.tick(1)
   return largest
  })()`)
 }
 assert(cross(page)>2)
 assert.equal(page.run('Yard.snapshot().passed.join()'),'2026-3')
 assert(cross(page)<=1)
 page.listeners.pagehide()
 const again=boot(storage)
 again.day('2027-01-20')
 assert(cross(again)<=1)
 again.day('2027-04-05')
 again.run("Yard.restore({visited:['2027-0']})")
 assert(cross(again)>2)
})

test('A fresh tab plays 53 weeks in under 3 minutes including storms and July fireworks',()=>{
 const {run,frame,dom}=boot()
 assert.equal(run('playing && !audible && rate===8 && mode==="week" && !year'),true)
 assert.equal(dom('week')['aria-pressed'],'true')
 assert.equal(dom('faster').disabled,true)
 const start=run('+date'),seasons=new Set()
 let fireworks=false
 let frames=0
 while(run("+date")-start<371*86400000&&frames<1800){
  frames++
  frame()
  seasons.add(run('a.season'))
  if(dom('phase').textContent==='July 4th')fireworks=true

 }
 assert.equal(run('+date')-start,371*86400000)
 assert(frames<1800)
 assert.equal(seasons.size,4)
 assert(fireworks)
})
test('Playback remembers separate speeds and pause state across modes and reloads',()=>{
 const store=new Map(),page=boot(store)
 const {day,click,run,frame,dom}=page
 day('2027-02-27');run('seek(0)')
 click('slower');click('day')
 assert.equal(run('rate'),1)
 for(let i=0;i<6;i++)click('faster')
 assert.equal(run('rate'),16)
 click('month')
 for(let i=0;i<6;i++)click('faster')
 assert.equal(run('rate'),4)
 assert.equal(dom('dateLabel').textContent,'February 2027')
 assert.equal(dom('play').title,'Play month')
 click('week')
 assert.equal(run('rate'),4)
 assert.match(dom('dateLabel').textContent,/Feb.*Mar/)
 click('play')
 for(let i=0;i<59;i++)frame()
 assert.equal(run('Almanac.iso(date)'),'2027-02-27')
 frame()
 assert.equal(run('Almanac.iso(date)'),'2027-03-06')
 click('play');frame()
 const again=boot(store)
 assert.equal(again.run('!playing && rate===4 && a.minute===0'),true)
 again.click('day');assert.equal(again.run('rate'),16)
 again.click('rate');assert.equal(again.run('rate'),1)
 again.click('year');assert.equal(again.run('playing && year && rate===1'),true)
 again.click('month');assert.equal(again.run('playing && !year && rate===4'),true)
})
test('Monthly playback keeps its day through leap February, a refresh and the next January',()=>{
 const store=new Map()
 let p=boot(store,true)
 p.day('2028-01-31');p.click('month');p.run('seek(0)');p.click('play')
 const next=()=>{
  for(let i=0;i<120;i++)p.frame()
  return p.run('Almanac.iso(date)')
 }
 assert.equal(next(),'2028-02-29')
 p.listeners.pagehide();p=boot(store,true)
 assert.equal(next(),'2028-03-31')
 for(let i=0;i<9;i++)next()
 assert.equal(next(),'2029-01-31')
 assert.equal(next(),'2029-02-28')
})
test('The Fourth belongs to one week or month even when the playhead skips July 4',()=>{
 const {day,click,run}=boot()
 for(const [d,on] of [['06-27',false],['06-28',true],['07-04',true],['07-05',false]]){
  day('2027-'+d)
  assert.equal(run('a.scene.fourth'),on)
 }
 day('2027-07-19');click('month');assert(run('a.scene.fourth'))
 click('day');assert(!run('a.scene.fourth'))
})
test('Storm patrol varies on demand, follows seasonal cues and leaves paused time intact',()=>{
 const {run,click,frame,listeners,dom}=boot()
 click('play')
 const type=word=>{for(const key of word)listeners.keydown({key,target:{tagName:'BODY'}})}
 for(const [prefix,index] of [['spring',0],['summer',1],['autumn',2],['winter',3],['fall',2]]){
  type(prefix+'Storm')
  assert.equal(run('Storm.current.season'),index)
  assert.equal(run('a.season'),index)
 }
 const first=run('JSON.stringify(Storm.current.bolts)')
 type('STORM')
 assert.notEqual(run('JSON.stringify(Storm.current.bolts)'),first)
 assert.equal(run('Storm.current.season'),2)
 const date=run('+date'),minute=run('a.minute')
 for(let i=0;i<120;i++)frame()
 assert(run('Storm.current.rain>.92 && Storm.current.cover===1 && !audible'))
 assert.equal(dom('phase').textContent,'Storm patrol')
 for(let i=0;i<150;i++)frame()
 assert.equal(run('Storm.current'),null)
 assert.equal(run('+date'),date);assert.equal(run('a.minute'),minute)
 assert.equal(run('Storm.snapshot().seen.length'),0)
 click('storm');assert(run('!!Storm.current'))
 listeners.keydown({key:'Escape',target:{tagName:'BODY'}});assert(!run('Storm.current'))
})
test('One automatic cell per calendar year survives reload, with no duplicates after scrubbing',()=>{
 const store=new Map(),p=boot(store)
 const target=p.run('Almanac.iso(Storm.target(2027))')
 p.day(target);p.run('seek(925)');p.click('play');p.frame()
 assert(p.run('Storm.current.auto && a.minute===930'))
 for(let i=0;i<25;i++)p.frame()
 p.click('play')
 const t=p.run('Storm.current.t');p.frame()
 assert.equal(p.run('Storm.current.t'),t)
 p.click('play')
 for(let i=0;i<72;i++)p.frame()
 assert(p.run('!Storm.current && playing && a.minute>930'))
 p.listeners.pagehide()
 const again=boot(store)
 assert.equal(again.run('Almanac.iso(Storm.target(2027))'),target)
 again.day(target);again.run('seek(925)');again.click('play');again.frame()
 assert.equal(again.run('Storm.current'),null)
 again.click('month')
 again.day(again.run('Almanac.iso(Storm.target(2028))').slice(0,8)+'01')
 again.run('seek(925)');again.click('play');again.frame()
 assert.equal(again.run('Storm.snapshot().seen.join()'),'2027,2028')
})
test('Thunder arrives after each lightning channel, with gentle light for reduced motion',()=>{
 const {run}=boot()
 const pairs=run(`(()=>{
  const e=Storm.begin(3),hits=[]
  for(let i=0;i<260;i++){
   Storm.tick(.1,b=>hits.push(e.t-b.at),true)
   if(e.flash>.116)throw Error('flash too bright')
  }
  return [hits.length,e.bolts.length,Math.min(...hits)]
 })()`)
 assert.equal(pairs[0],pairs[1]);assert(pairs[2]>=.34)
})
test('Reduced motion skips automatic storms without losing Storm patrol',()=>{
 assert.doesNotMatch(read('index.html'),/id="annual"|One storm a year/)
 const again=boot(new Map(),true)
 again.day(again.run('Almanac.iso(Storm.target(2029))'))
 again.run('seek(910)');again.click('play');again.frame()
 assert.equal(again.run('Storm.current'),null)
 again.click('storm');assert.equal(again.run('Storm.current.auto'),false)
})
test('Day, week and month include exactly one scheduled date in a full year',()=>{
 const {run}=boot()
 for(const mode of ['day','week','month']){
  const count=run(`(()=>{
   let d=new Date('2028-01-01'),n=0
   while(d.getUTCFullYear()===2028){
    if(Storm.due(d,'${mode}',Almanac.stopFor(d)))n++
    d=Almanac.nextDate(d,'${mode}',1)
   }
   return n
  })()`)
  assert.equal(count,1)
 }
})
test('A storm stays silent until unmuted and thunder follows the master sound control',async()=>{
 const {run,click,frame}=boot()
 run(`let sources=0
 class AudioContext{
  currentTime=0;sampleRate=8000
  resume(){}
  node(){
   const p={setValueAtTime(){},linearRampToValueAtTime(){},exponentialRampToValueAtTime(){},setTargetAtTime(){}}
   return {gain:p,frequency:p,Q:p,connect(n){return n},start(){},stop(){}}
  }
  createBufferSource(){sources++;return this.node()}
  createBiquadFilter(){return this.node()}
  createGain(){return this.node()}
  createOscillator(){return this.node()}
  createBuffer(){return {getChannelData:()=>new Float32Array(512)}}
 }
 function setTimeout(){}
 function clearTimeout(){}
 `)
 click('storm')
 for(let i=0;i<90;i++)frame()
 assert(run('!audio && sources===0'))
 await click('sound')
 assert(run('audible && sources===1'))
 for(let i=0;i<76;i++)frame()
 assert(run('sources>=5'))
 await click('sound')
 const muted=run('sources')
 run('thunder({power:1})')
 assert.equal(run('sources'),muted)
})
test('Crickets sing in stereo on summer nights and fade at sunrise and in a storm',()=>{
 const {run}=boot()
 assert.equal(run('summerNight(1,-110,null)'),1)
 assert.equal(run('summerNight(1,100,null)'),0)
 assert.equal(run('summerNight(1,-110,{})'),0)
 for(const season of [0,2,3])assert.equal(run('summerNight('+season+',-90,null)'),0)
 assert(run('summerNight(1,-5,null)>0 && summerNight(1,-5,null)<1'))
 assert(run(`(()=>{
  const channels=[]
  const buffer=cricketBed({sampleRate:44100,createBuffer(n,len){
   for(let i=0;i<n;i++)channels.push(new Float32Array(len))
   return {getChannelData:i=>channels[i]}
  }})
  const [l,r]=channels
  return l.length===13*44100 && l.every(x=>Math.abs(x)<.24) &&
    l.some((x,i)=>x>.02&&x!==r[i]) && r.some(x=>x>.02)
 })()`))
})
test('Phone sky crops the wide shelf, leaving a gap above the horizon',()=>{
 const {run}=boot()
 const spans=run(`(()=>{
  const c=document.createElement('canvas').getContext('2d')
  const size=[]
  c.drawImage=(_,x,y,w,h)=>size.push([w,h])
  Storm.begin(1);Storm.tick(10,()=>{},false)
  Storm.sky(393,852,a,{exposure:1},false)
  Storm.sky(1280,720,a,{exposure:1},false)
  return size
 })()`)
 assert(spans[0][0]>3*spans[1][0])
 assert.equal(spans[0][1],spans[1][1])
 assert(spans[0][1]*.713<.604)
})

const $=id=>document.getElementById(id)
const icons={
 Spring:'M12 22v-9Q12 4 3 5q0 9 9 9m0 3Q12 7 22 6q-1 10-10 11',
 Summer:'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0',
 Autumn:'M4.5 17C1 5 14 8 20 3c1 12-3 19-14 15m-3 3L15 10',
 Winter:'M12 2v20m-3-18 3 3 3-3M9 20l3-3 3 3M3.34 7 20.66 17M3.34 17 20.66 7M4 10l4-1-1-4m10 14-1-4 4-1M7 19l1-4-4-1m16-4-4-1 1-4',
 play:'M6.5 4.5Q6.5 3 8 4l12 7.2q1 .8 0 1.6L8 20q-1.5 1-1.5-.5Z',
 pause:'M6 4h4v16H6zm8 0h4v16h-4Z',
 muted:'M3 9h4l5-4v14l-5-4H3ZM16 10l5 5m0-5-5 5',
 loud:'M2 9h4l5-4v14l-5-4H2ZM15 8q4 4 0 8m3-11q7 7 0 14',
 settings:'M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M11 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m6 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m-6 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
 full:'M4 9V4h5m6 0h5v5m0 6v5h-5M9 20H4v-5',
 exit:'M9 4v5H4m11-5v5h5m0 6h-5v5M9 20v-5H4',
 close:'M5 5l14 14M5 19 19 5',
 Night:'M20.5 14A9 9 0 0 1 10 3.5 9 9 0 1 0 20.5 14Z',
 Sunrise:'M2 17h20M5 20h14M7 17a5 5 0 0 1 10 0M2 12h2m16 0h2M5 7l1.5 1.5m11 0L19 7M12 9V2m-3 3 3-3 3 3',
 Sunset:'M2 17h20M5 20h14M7 17a5 5 0 0 1 10 0M2 12h2m16 0h2M5 7l1.5 1.5m11 0L19 7M12 2v7m-3-3 3 3 3-3'}
const icon=name=>'<svg aria-hidden="true" viewBox="0 0 24 24" fill="'+(['play','pause'].includes(name)?'currentColor':'none')+'" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="'+icons[name]+'"/></svg>'
const names=['Spring','Summer','Autumn','Winter'], dawns=[393,345,440,468], dusks=[1210,1264,1115,1015]
const clamp=(n,min=0,max=1)=>Math.max(min,Math.min(n,max)),mix=Lighting.mix
let view=$('view'),draw
const air=$('air'),ctx=air.getContext('2d')
try{draw=Lighting.engine(view)}
catch(error){
 console.warn('Switching to the canvas renderer',error)
 const next=view.cloneNode(false)
 view.replaceWith(next);view=next;draw=Lighting.flat(view)
}
const saved=Almanac.read()
Yard.restore(saved.visitors)
Storm.restore(saved.storm)
let date=saved.date,mode=saved.mode,rate
let anchor=saved.anchor||date.getUTCDate()
const speeds={...Almanac.defaults}
for(const id of Object.keys(speeds)){
 const value=saved.speeds?.[id]
 if(Almanac.rates.includes(value))speeds[id]=Math.min(value,Almanac.caps[id])
}
const initial=Almanac.stopFor(date)
const a={season:2,from:2,minute:saved.minute,blend:1,snow:0,elapsed:0,wind:.4,cloud:.62,x:0,y:0,zoom:1}
const motionPreference=matchMedia('(prefers-reduced-motion: reduce)')
let reduced=motionPreference.matches
$('motion').checked=saved.motion??!reduced
const sliders=['wind','cloud','zoom','pan','drift']
const defaultDrift=20
$('drift').value=defaultDrift
for(const id of sliders){
 if(Number.isFinite(saved[id]))$(id).value=saved[id]
}
let playing=false,last=performance.now(),start=0,width,height,panX=0,panY=saved.tilt||0,dirty=true,drag=null,mouseX=0,mouseY=0
function resize(){
 width=innerWidth;height=innerHeight
 const ratio=Math.min(devicePixelRatio,2,Math.sqrt(2700000/(width*height)))
 for(const el of [view,air]){el.width=Math.round(width*ratio);el.height=Math.round(height*ratio)}
 ctx.setTransform(ratio,0,0,ratio,0,0);dirty=true
}
resize();addEventListener('resize',resize)
view.addEventListener('webglcontextrestored',()=>location.reload())
function button(id,symbol,title){
 const el=$(id);el.innerHTML=icon(symbol);el.title=title;el.setAttribute('aria-label',title)
}
for(const id of ['full','close','settings'])$(id).innerHTML=icon(id)
button('sound','muted','Turn on sound')
// One representative day per stop. The two extra stops share the original
// summer and fall palettes so the day scrubber works throughout the loop.
const calendar=[
 {season:0,grazing:true}, {season:1}, {season:1,fourth:true},
 {season:2}, {season:2,grazing:true}, {season:3}
]
const regular=[0,1,3,5]
let stop=initial,corn=saved.corn,blue=saved.blue,year=!!saved.year,yearSeconds=saved.yearSeconds||0,oldMinute=-1
a.season=a.from=calendar[stop].season
function scene(){return {...calendar[stop],corn,blue,fourth:Almanac.includesFourth(date,period())}}
a.scene=a.previous=scene()
function persist(){
 Almanac.save({date,mode,anchor,speeds,storm:Storm.snapshot(),visitors:Yard.snapshot(),minute:a.minute,rate,corn,blue,playing,year,yearSeconds,
  motion:$('motion').checked,wind:+$('wind').value,cloud:+$('cloud').value,
  zoom:+$('zoom').value,drift:+$('drift').value,pan:+$('pan').value,tilt:panY})
}
addEventListener('pagehide',persist)
document.addEventListener('visibilitychange',()=>{
 if(document.hidden)persist()
 last=performance.now()
})
function period(){return year?'year':mode}
function syncPlayback(){
 const active=period()
 rate=speeds[active]
 for(const id of Almanac.modes){
  $(id).setAttribute('aria-pressed',active===id)
  $(id).title='One sunrise and sunset per '+id
 }
 const duration=year?55:Almanac.secondsPerCycle
 const summary=(year?'Speed run':'One '+mode)+' in '+duration/rate+' seconds'
 $('rate').textContent=(({.125:'⅛',.25:'¼',.5:'½'})[rate]||rate)+'×'
 $('rate').setAttribute('aria-label',summary+', reset to 1 times')
 $('rate').title=summary+'. Reset to 1×'
 $('slower').disabled=rate===Almanac.rates[0]
 $('faster').disabled=rate>=Almanac.caps[active]
 button('play',playing?'pause':'play',(playing?'Pause ':'Play ')+(year?'speed run':mode))
 $('dateLabel').textContent=Almanac.label(date,active)
 $('time').setAttribute('aria-label',year?'Time of day':'Time of day for this '+mode)
 a.scene.fourth=Almanac.includesFourth(date,active)
 dirty=true;oldMinute=-1;persist()
}
function speed(index){
 const active=period()
 speeds[active]=Almanac.rates[clamp(index,0,Almanac.rates.indexOf(Almanac.caps[active]))]
 syncPlayback()
}
$('slower').onclick=()=>speed(Almanac.rates.indexOf(rate)-1)
$('faster').onclick=()=>speed(Almanac.rates.indexOf(rate)+1)
$('rate').onclick=()=>speed(Almanac.rates.indexOf(1))
function play(state){playing=state;if(Storm.current)Storm.current.paused=!state;syncPlayback()}
for(const id of Almanac.modes)$(id).onclick=()=>{
 if(id!==mode||year){clearStorm();anchor=date.getUTCDate()}
 mode=id;year=false;yearSeconds=0
 syncPlayback()
}
play(saved.playing);$('play').onclick=()=>play(!playing)
const seasons=$('seasons')
names.forEach((name,i)=>{
 const el=document.createElement('button')
 el.innerHTML=icon(name)+name;el.onclick=()=>change(i);seasons.append(el)
})
function refresh(){
 const next=scene()
 if(a.scene.season!==next.season||a.scene.corn!==corn||a.scene.blue!==blue||!!a.scene.grazing!==!!next.grazing){
  a.previous=a.blend<.5?a.previous:a.scene
  a.from=a.previous.season
  a.blend=$('motion').checked?0:1;start=performance.now()
  a.scene=next
 }else Object.assign(a.scene,{fourth:!!next.fourth})
 a.season=next.season
 $('dateLabel').dateTime=$('date').value=Almanac.iso(date)
 $('dateLabel').textContent=Almanac.label(date,period())
 for(const [id,on] of [['corn',corn],['soy',!corn],['blue',blue],['white',!blue]]){
  $(id).setAttribute('aria-pressed',on)
 }
 setSeason();oldMinute=-1;dirty=true;persist()
}
function setDate(next,advancing=false){
 if(!Number.isFinite(next.getTime())||next.getUTCFullYear()<1000||next.getUTCFullYear()>9999)return
 if((Almanac.cropYear(next)-Almanac.cropYear(date))%2)corn=!corn
 if(!advancing){clearStorm();anchor=next.getUTCDate()}
 date=next;stop=Almanac.stopFor(next);yearSeconds=0
 refresh()
}
function visit(index,auto=false){
 if(!auto&&year){year=false;play(false)}
 const s=calendar[index].season
 const d=dawns[a.season],e=dusks[a.season],morning=a.minute<(d+e)/2
 const diff=a.minute-(morning?d:e)
 if(Math.abs(diff)<100)a.minute=(morning?dawns[s]:dusks[s])+diff
 if(calendar[index].fourth){a.minute=1335;Yard.show()}
 else if(auto)a.minute=dusks[s]-38
 setDate(Almanac.visit(date,index))
}
function change(s){visit(regular[s])}
$('date').onchange=()=>{
 if(!$('date').value)return
 year=false;play(false);setDate(new Date($('date').value))
}
function startAt({date:next,minute},tour=false){
 year=tour;a.minute=minute;setDate(next)
 if(tour)a.minute=stop===2?1335:dusks[a.season]-38
 play(true);panel(false)
}
$('today').onclick=()=>startAt(Almanac.now())
$('year').onclick=()=>startAt(Almanac.now(),true)
$('fourth').onclick=()=>{play(false);visit(2);panel(false)}
$('harvest').onclick=()=>{play(false);visit(4);seek(dusks[2]-75);panel(false)}
for(const id of ['corn','soy','blue','white'])$(id).onclick=()=>{
 if(id==='corn'||id==='soy')corn=id==='corn'
 else blue=id==='blue'
 refresh()
}
function setSeason(){
 Array.from(seasons.children).forEach((el,i)=>el.setAttribute('aria-pressed',i===a.season))
 const phases=$('phases');phases.replaceChildren()
 const dawn=dawns[a.season],dusk=dusks[a.season]
 ;[0,dawn,Math.round((dawn+dusk)/2),dusk,1440].forEach((minute,i)=>{
  const el=document.createElement('button'),name=['Night','Sunrise','Noon','Sunset','Night'][i]
  el.innerHTML=icon(name==='Noon'?'Summer':name)
  el.style.left=minute/14.4+'%';el.title=name;el.setAttribute('aria-label',name)
  el.onclick=()=>seek(minute);phases.append(el)
 })
}
refresh()
$('ticks').innerHTML='<i></i>'.repeat(97)
function seek(minute){clearStorm();year=false;a.minute=clamp(minute,0,1440);play(false);dirty=true}
$('time').oninput=e=>seek(+e.target.value)
function clock(l){
 const minute=Math.floor(a.minute),hour=Math.floor(minute/60)%24
 const hm=(hour%12||12)+':'+String(minute%60).padStart(2,'0')
 const ap=hour<12?'AM':'PM'
 const phase=l.delta< -72?'Night':l.delta< -36?'Blue hour':l.delta<=42?(l.dawn?'Sunrise':'Sunset'):l.delta<92?'Golden hour':Math.abs(a.minute-(dawns[a.season]+dusks[a.season])/2)<40?'Noon':l.dawn?'Morning':'Afternoon'
 $('hour').innerHTML=hm+' <small>'+ap+'</small>';$('phase').textContent=Storm.current?(a.season===3?'Thundersnow':'Storm patrol'):a.scene.fourth&&a.minute>=1290?'July 4th':stop===4?'After harvest':phase
 $('time').value=minute;$('time').setAttribute('aria-valuetext',hm+' '+ap+', '+phase)
 Array.from($('phases').children).forEach((el,i)=>el.setAttribute('aria-current',el.title===phase&&(phase!=='Night'||(i===0)===l.dawn)))
}
function panel(on){
 $('panel').hidden=!on;$('settings').setAttribute('aria-expanded',on)
}
$('settings').onclick=()=>panel($('panel').hidden)
$('close').onclick=()=>panel(false)
document.addEventListener('pointerdown',e=>{if(!e.target.closest('#settings,#panel'))panel(false)})
function quiet(on){
 document.body.classList.toggle('quiet',on);panel(false)
 document.querySelector('.speed').inert=on
 for(let el of [document.querySelector('footer'),$('sound'),$('settings')])el.inert=on
 button('full',on?'exit':'full',on?'Show controls':'Full screen')
}
$('full').onclick=async()=>{
 const on=!document.body.classList.contains('quiet')
 quiet(on)
 try{
  if(on)await document.documentElement.requestFullscreen?.()
  else if(document.fullscreenElement)await document.exitFullscreen()
 }catch{} // Inline viewers can still hide the controls.
}
document.addEventListener('fullscreenchange',()=>quiet(!!document.fullscreenElement))
function update(){
 a.wind=$('wind').value/100;a.cloud=$('cloud').value/100
 a.zoom=$('zoom').value/100;panX=$('pan').value*1.35
 $('drift').disabled=reduced||!$('motion').checked
 for(const id of sliders){
  let v=+$(id).value
  let label=v+'%'
  if(id==='pan')label=v===0?'Center':Math.abs(v)+'% '+(v<0?'left':'right')
  if(id==='drift'&&(!v||$('drift').disabled))label=reduced?'Reduced motion':'Off'
  $(id).previousElementSibling.value=label
  $(id).setAttribute('aria-valuetext',label)
 }
 dirty=true
}
for(const id of [...sliders,'motion'])$(id).oninput=update
motionPreference.addEventListener('change',e=>{reduced=e.matches;update()})

// Only listen after the user opts in. Sensor readings stay in this tab's memory.
let tiltX=0,tiltY=0,neutral=null,tiltTimer
const tilt=$('tilt'),statusLine=$('tiltStatus')
$('tiltOption').hidden=typeof DeviceOrientationEvent==='undefined'||!navigator.maxTouchPoints
function calibrate(){
 neutral=null;tiltX=tiltY=0;dirty=true
}
function orient({alpha,beta,gamma}){
 if(!tilt.checked||!Number.isFinite(beta)||!Number.isFinite(gamma))return
 const {sin,cos,PI,tanh}=Math,rad=PI/180
 const angle=(screen.orientation?.angle??globalThis.orientation??0)*rad
 const heading=(alpha??0)*rad,b=beta*rad,g=gamma*rad
 if(!neutral||neutral.angle!==angle){
  clearTimeout(tiltTimer);statusLine.textContent=''
  neutral={angle,heading,b,g}
 }
 // Project the screen normal onto the original phone's right and up axes.
 // Z-X-Y rotation keeps yaw continuous across north and near vertical.
 const yaw=heading-neutral.heading
 const x=cos(yaw)*sin(g)+sin(yaw)*sin(b)*cos(g)
 const y=sin(yaw)*sin(g)-cos(yaw)*sin(b)*cos(g)
 const z=cos(b)*cos(g)
 const right=x*cos(neutral.g)-(z*cos(neutral.b)-y*sin(neutral.b))*sin(neutral.g)
 const up=y*cos(neutral.b)+z*sin(neutral.b)
 tiltX=32*tanh(4*(up*sin(angle)-right*cos(angle)))
 tiltY=20*tanh(4*(up*cos(angle)+right*sin(angle)))
 dirty=true
}
function stopTilt(message=''){
 if(tiltTimer!==undefined)clearTimeout(tiltTimer)
 removeEventListener('deviceorientation',orient)
 tilt.checked=false;$('calibrate').hidden=true
 statusLine.textContent=message;calibrate()
}
$('calibrate').onclick=calibrate
tilt.onchange=async()=>{
 if(!tilt.checked){stopTilt();return}
 tilt.disabled=true
 try{
  if(DeviceOrientationEvent.requestPermission&&await DeviceOrientationEvent.requestPermission()!=='granted'){
   stopTilt('Motion access was denied. You can still drag to look around.')
   return
  }
  if(!tilt.checked)return
  calibrate();$('calibrate').hidden=false
  statusLine.textContent='Tilt your phone gently to look around.'
  addEventListener('deviceorientation',orient)
  tiltTimer=setTimeout(()=>stopTilt('No motion detected. Try again or drag to look around.'),6000)
 }catch{
  stopTilt('Motion access is unavailable. Drag to look around.')
 }finally{tilt.disabled=false}
}
function center(){
 calibrate()
 $('pan').value=0;$('zoom').value=100;panY=0;mouseX=mouseY=0;update()
}
$('reset').onclick=()=>{
 $('wind').value=40;$('cloud').value=62;$('motion').checked=!reduced
 stopTilt();$('drift').value=defaultDrift
 mode='week';Object.assign(speeds,Almanac.defaults)
 startAt(Almanac.arrival());corn=blue=true;refresh();center();Yard.reset();persist()
}
update()
// Orbit the user's viewpoint on the ambient clock, independent of calendar speed.
// Ease changes in radius separately so dragging and hovering stay responsive.
let radius=+$('drift').value*.4,lookX=panX,lookY=panY
function moveCamera(dt){
 const target=+$('drift').value*.4
 radius=$('drift').disabled?0:mix(radius,target,1-Math.exp(-dt*1.6))
 if(Math.abs(radius-target)<.001)radius=target
 const k=$('motion').checked&&!reduced ? .18 : 1
 lookX=mix(lookX,panX+mouseX+tiltX/a.zoom,k)
 lookY=mix(lookY,panY+mouseY+tiltY/a.zoom,k)
 // Compensate for the narrower foreground on a portrait screen and for zoom.
 const stretch=Math.sqrt(clamp(width/height*.75,.36,1))
 const angle=a.elapsed*Math.PI/16
 a.x=clamp(lookX+radius*Math.sin(angle)/stretch/a.zoom,-218,218)
 a.y=clamp(lookY+radius*Math.cos(angle)*stretch/a.zoom,-96,96)
}
let taps=0,previousTap=0
$('dateLabel').onclick=()=>{
 const now=performance.now()
 taps=now-previousTap<750?taps+1:1;previousTap=now
 if(taps===4){Yard.summon();dirty=true;taps=0}
}
view.onpointerdown=e=>{
 view.setPointerCapture(e.pointerId)
 if(Yard.tap(e.clientX,e.clientY)){dirty=true;return}
 drag={id:e.pointerId,x:e.clientX,y:e.clientY,pan:panX,tilt:panY}
}
view.onpointermove=e=>{
 if(drag&&e.pointerId===drag.id){
  $('pan').value=clamp((drag.pan+(drag.x-e.clientX)*720/width/a.zoom)/1.35,-100,100)
  panY=clamp(drag.tilt+(drag.y-e.clientY)*460/height/a.zoom,-66,66)
  update()
 }else if(e.pointerType==='mouse'){
  mouseX=24*(e.clientX/width-.5);mouseY=13*(e.clientY/height-.5);dirty=true
 }
}
view.onlostpointercapture=()=>drag=null
view.ondblclick=center
view.onwheel=e=>{e.preventDefault();$('zoom').value=clamp(+$('zoom').value-e.deltaY*.1,100,210);update()}
addEventListener('keydown',e=>{
 if(!e.ctrlKey&&!e.metaKey&&!e.altKey&&!e.repeat&&Yard.key(e.key,performance.now()))dirty=true
 if(!e.ctrlKey&&!e.metaKey&&!e.altKey&&!e.repeat&&(e.target.tagName!=='INPUT'||e.target.type==='range'||e.target.type==='checkbox')){
  const chosen=Storm.key(e.key,performance.now())
  if(chosen!==undefined)startStorm(chosen)
 }
 if(e.key==='Escape'){
  if(Storm.current)clearStorm()
  else {panel(false);quiet(false)}
 }
 if(e.target.tagName!=='INPUT'&&['+','=','-'].includes(e.key)&&!e.metaKey&&!e.ctrlKey){
  e.preventDefault();speed(Almanac.rates.indexOf(rate)+(e.key==='-'?-1:1))
 }
 if(e.target.tagName==='INPUT'||e.target.tagName==='BUTTON')return
 if(e.key===' '){e.preventDefault();play(!playing)}
 if(e.key==='ArrowLeft'||e.key==='ArrowRight')seek(a.minute+(e.key==='ArrowLeft'?-10:10))
 if(e.key==='ArrowUp'||e.key==='ArrowDown')change((a.season+(e.key==='ArrowUp'?1:3))%4)
 if(e.key==='0')center()
})
// A handful of wingbeats, wind-borne leaves, snow and fireflies.
let seed=9
const rand=()=>((seed=Math.imul(seed,1664525)+1013904223>>>0)/4294967296)
const motes=Array.from({length:280},()=>[rand(),rand(),rand(),rand()])
function weatherButton(){
 const on=!!Storm.current
 $('storm').textContent=on?'Clear skies':'Storm patrol'
 $('storm').title=on?'End this storm':'Start a storm in this season'
 $('storm').setAttribute('aria-pressed',on)
 dirty=true;oldMinute=-1
}
function clearStorm(){
 if(!Storm.current)return
 Storm.end();weatherButton()
}
function startStorm(chosen=-1,automatic=false){
 if(chosen>=0&&chosen!==a.season)change(chosen)
 Storm.begin(a.season,automatic?date.getUTCFullYear():null)
 weatherButton();persist()
}
$('smokey').onclick=()=>{panel(false);Yard.summon();dirty=true}
$('coco').onclick=()=>{panel(false);Yard.invite();dirty=true}
$('storm').onclick=()=>{
 if(Storm.current)clearStorm()
 else startStorm()
 panel(false)
}
function atmosphere(l){
 ctx.clearRect(0,0,width,height)
 Yard.paint(ctx,a,l,width,height)
 const t=a.elapsed,k=Math.min(height/900,width/1024)
 const day=clamp((l.delta+55)/72)
 for(let i=0;i<motes.length;i++){
  const [x,y,z,q]=motes[i], r=(.35+z)*k
  if(a.snow>0){
   ctx.fillStyle='rgba(255,249,242,'+a.snow*(.22+.55*q)+')'
   ctx.beginPath();ctx.arc((x+t*.034*a.wind+Math.sin(t+q*66)*.015)%1*width,(y+t*.066*(z+.3))%1*height,r*1.9,0,6.29);ctx.fill()
  }
  if(a.season===2&&i<14&&a.wind>0){
   let f=(y+t*.064*(z+.3))%1
   const pos=(x*.35+f*a.wind*.62+.038*Math.sin(f*15+x*100))*width
   ctx.fillStyle='rgba(158,64,25,'+day*clamp((1-f)*4)*a.blend*.93+')'
   ctx.beginPath();ctx.ellipse(pos,f*height,r*5,r*(1.6+Math.sin(t*4+i)),t*1.6+x*36,0,6.29);ctx.fill()
  }
  if(!l.bank&&a.season===1&&i<75&&l.delta<80){
   const alpha=Math.pow(Math.max(0,Math.sin(t*(.9+q)+i)),6)*a.blend*clamp(1-l.delta/80)
   ctx.fillStyle='rgba(255,239,116,'+alpha+')';ctx.shadowColor='#ffb01f';ctx.shadowBlur=9
   ctx.beginPath();ctx.arc(x*width+22*Math.sin(t*.71+i),(.6+.4*y)*height+21*Math.cos(t+i),r*1.8,0,6.29);ctx.fill();ctx.shadowBlur=0
  }
 }
 Storm.near(ctx,width,height,l.gentle)
}
// Locally synthesized wind and occasional birdsong, only after an explicit click.
let audio,volume,airGain,chirpTimer,noiseBuffer,rainGain,audible=false
// The nearer the fork, the shorter the delay before its crack and rolling bass.
function thunder(b){
 if(!audio||!audible)return
 const t=audio.currentTime
 for(let i=0;i<4;i++){
  const source=audio.createBufferSource(),filter=audio.createBiquadFilter(),env=audio.createGain()
  const start=t+(i?i*.31+Math.random()*.23:0)
  const length=i?1.6+Math.random()*1.6:.52
  source.buffer=noiseBuffer
  filter.type='lowpass';filter.Q.value=i?1.8:0
  filter.frequency.setValueAtTime(i?95+Math.random()*87:300+830*b.power,start)
  filter.frequency.exponentialRampToValueAtTime(48,start+length)
  env.gain.setValueAtTime(0,start)
  env.gain.linearRampToValueAtTime((i?1.48/i:.64)*b.power,start+(i?.17:.024))
  env.gain.exponentialRampToValueAtTime(.0001,start+length)
  source.connect(filter).connect(env).connect(volume)
  source.start(start,Math.random()*4);source.stop(start+length)
 }
}
// Stagger three callers across the yard. Each chirp is a small cluster of
// wing strokes with a fast attack, a falling pitch and a longer quiet gap.
let cricketGain
function summerNight(season,delta,storm){
 return season===1&&!storm?clamp((24-delta)/84):0
}
function cricketBed(ac){
 const hz=ac.sampleRate,seconds=13,buffer=ac.createBuffer(2,hz*seconds,hz)
 const left=buffer.getChannelData(0),right=buffer.getChannelData(1)
 for(const [pitch,spacing,pan,level] of [[4090,.64,.22,.082],[4550,.48,.78,.059],[3660,.88,.62,.048]]){
  let at=Math.random()*.33
  while(at<seconds-.33){
   const gain=level*(.68+.32*Math.cos(at*1.57+pan*10))
   const f=Math.min(.39*hz,pitch*(.99+Math.random()*.02))
   const pulses=3+Math.floor(Math.random()*3)
   for(let j=0;j<pulses;j++){
    const start=Math.floor(hz*(at+j*.041)),length=.021+Math.random()*.007
    for(let i=0;i<length*hz;i++){
     const t=i/hz,u=t/length
     const signal=gain*Math.sin(Math.PI*u)**2*Math.sin(2*Math.PI*f*t*(1-.013*u))
     left[start+i]+=signal*(1-pan);right[start+i]+=signal*pan
    }
   }
   at+=spacing*(.85+Math.random()*.31)+(Math.random()<.13?.65:0)
  }
 }
 return buffer
}
function crickets(level){
 if(level>0&&!cricketGain){
  cricketGain=audio.createGain();cricketGain.gain.value=0
  const bed=audio.createBufferSource()
  bed.buffer=cricketBed(audio);bed.loop=true
  bed.connect(cricketGain).connect(volume);bed.start()
 }
 if(cricketGain)cricketGain.gain.setTargetAtTime(level,audio.currentTime,.12)
}
function chirp(){
 if(!audible)return
 if(!Storm.current&&a.minute>dawns[a.season]-40&&a.minute<dusks[a.season]+5){
  const base=1700+Math.random()*1300
  for(let i=0;i<3;i++){
   const note=audio.createOscillator(),env=audio.createGain(),t=audio.currentTime+i*.165
   note.frequency.setValueAtTime(base*.7,t);note.frequency.exponentialRampToValueAtTime(base*(1.3-i*.08),t+.064)
   note.frequency.exponentialRampToValueAtTime(base*.79,t+.119)
   env.gain.setValueAtTime(0,t);env.gain.linearRampToValueAtTime(.026,t+.035);env.gain.exponentialRampToValueAtTime(.0001,t+.14)
   note.connect(env).connect(volume);note.start(t);note.stop(t+.15)
  }
 }
 chirpTimer=setTimeout(chirp,6500+Math.random()*10500)
}
$('sound').onclick=async()=>{
 if(!audio){
  audio=new AudioContext();volume=audio.createGain();volume.gain.value=0;volume.connect(audio.destination)
  const buffer=audio.createBuffer(2,audio.sampleRate*9,audio.sampleRate)
  for(let channel=0;channel<2;channel++){
   let samples=buffer.getChannelData(channel)
   for(let i=0;i<samples.length;i++)samples[i]=Math.random()*2-1
  }
  noiseBuffer=buffer
  const src=audio.createBufferSource();src.buffer=buffer;src.loop=true
  airGain=audio.createBiquadFilter();airGain.frequency.value=510;airGain.Q.value=-4
  const wave=audio.createOscillator(),depth=audio.createGain();wave.frequency.value=.116;depth.gain.value=125
  wave.connect(depth).connect(airGain.frequency);wave.start()
  rainGain=audio.createGain();rainGain.gain.value=0
  const rain=audio.createBiquadFilter();rain.type='bandpass';rain.frequency.value=2370;rain.Q.value=.4
  src.connect(rain).connect(rainGain).connect(volume)
  src.connect(airGain).connect(volume);src.start()
 }
 await audio.resume();audible=!audible;clearTimeout(chirpTimer)
 if(audible)chirp()
 dirty=true
 volume.gain.setTargetAtTime(audible?.32:0,audio.currentTime,.13)
 button('sound',audible?'loud':'muted',audible?'Mute sound':'Turn on sound')
 $('sound').setAttribute('aria-pressed',audible)
}
let lastSave=0
function frame(now){
 requestAnimationFrame(frame)
 if(document.hidden||now-last<32&&!dirty)return
 // The calendar follows elapsed foreground time even across expensive repaints.
 // Keep a smaller step for character motion so a slow frame can't skip a gesture.
 const elapsed=Math.min(2,Math.max(0,(now-last)*.001));last=now
 const dt=Math.min(.12,elapsed)
 // Keep a storm on its own clock. The nine-second annual visit fits inside
 // the three-minute Week loop, even at a calendar boundary with two visits.
 if(Storm.current){
  if(!Storm.current.paused){
   Storm.tick(elapsed,thunder,reduced||!$('motion').checked)
   if(!Storm.current)weatherButton()
   dirty=true
  }
 }else if(playing){
  const before=a.minute
  if(year){
   yearSeconds+=elapsed*rate
   if(!reduced&&yearSeconds>=2&&Storm.due(date,'year',stop))startStorm(-1,true)
   else if(yearSeconds>=(a.scene.fourth?15:8)){
    // A run starting in late summer has already passed the Fourth.
    const afterFourth=stop===1&&(date.getUTCMonth()>6||date.getUTCMonth()===6&&date.getUTCDate()>5)
    visit(afterFourth?3:(stop+1)%calendar.length,true)
   }
  }else{
   a.minute+=elapsed*rate*1440/Almanac.secondsPerCycle
   if(before<930&&a.minute>=930&&!reduced&&Storm.due(date,mode,stop)){
    a.minute=930;startStorm(-1,true)
   }
   while(a.minute>=1440-1e-8){
    a.minute=Math.max(0,a.minute-1440)
    const next=Almanac.nextDate(date,mode,anchor)
    if(next.getUTCFullYear()>9999){play(false);break}
    setDate(next,true)
   }
  }
  dirty=true
 }
 if(Yard.tick(dt))dirty=true
 if($('motion').checked){a.elapsed+=dt;dirty=true}
 if(a.blend<1){
  const t=clamp((now-start)/1100)
  a.blend=t*t*(3-2*t);dirty=true
 }
 if(a.blend===1){a.from=a.season;a.previous=a.scene}
 a.snow=mix(+(a.from===3),+(a.season===3),a.blend)
 if(!dirty)return
 moveCamera(dt)
 const l=Lighting.light(a.minute,dawns[a.season],dusks[a.season])
 l.sisters=Almanac.sisters(date,a.minute,l.delta,width/height)
 l.gentle=reduced||!$('motion').checked
 l.cover=Storm.current?.cover||0;l.gust=l.gentle?0:Storm.current?.gust||0
 l.flash=Storm.current?.flash||0
 l.bank=Storm.sky(width,height,a,l,l.gentle)
 l.bursts=l.bank?null:Yard.sky(a,width,height,view.width/width)
 if($('motion').checked&&!Storm.current){
  const pace=year?rate:rate*96/Almanac.secondsPerCycle
  Yard.schedule(dt,date,a,l,pace,playing)
 }
 if(oldMinute!==Math.floor(a.minute)){clock(l);oldMinute=Math.floor(a.minute)}
 if(now-lastSave>=1000){persist();lastSave=now}
 if(airGain&&audible){
  crickets(summerNight(a.season,l.delta,Storm.current))
  airGain.frequency.setTargetAtTime(270+a.wind*600+l.gust*1150,audio.currentTime,.2)
  rainGain.gain.setTargetAtTime((Storm.current?.rain||0)*(a.season===3?.025:.19),audio.currentTime,.15)
 }
 draw(a,l);atmosphere(l);dirty=false
}
requestAnimationFrame(frame)

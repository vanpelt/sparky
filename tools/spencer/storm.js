// Storm patrol. The horizon and the lightning go behind the town. Rain, snow
// and beads on the kitchen glass are drawn on the near side of the tree.
const Storm=(()=>{
 const {sin,cos,exp,min,max,abs,floor,PI}=Math
 const unit=x=>min(1,max(0,x)),smooth=x=>unit(x)**2*(3-2*unit(x))
 const mix=(a,b,t)=>a+(b-a)*t
 function generator(seed){
  return ()=>((seed=Math.imul(seed,1664525)+1013904223>>>0)>>>0)/4294967296
 }
 let salt=Math.random()*4294967296>>>0,seen=new Set(),serial=0
 let bank=null,surface=null,event=null,keys='',lastKey=0
 function restore(v){
  if(Number.isInteger(v?.salt))salt=v.salt
  seen=new Set(v?.seen||[])
 }
 function snapshot(){return {salt,seen:[...seen]}}
 // Draw a date independently for each calendar year, avoiding July fireworks.
 function target(y){
  const rand=generator(salt^Math.imul(y,2654435761))
  rand()
  const m=[3,4,4,5,5,7,7,8,9][floor(rand()*9)]
  return new Date(Date.UTC(y,m,9+floor(rand()*12)))
 }
 function due(date,mode,stop){
  const y=date.getUTCFullYear()
  if(seen.has(y))return false
  const d=target(y)
  if(mode==='year')return stop===Almanac.stopFor(d)
  if(mode==='month')return date.getUTCMonth()===d.getUTCMonth()
  return +date<=+d&&+d-+date<(mode==='week'?7:1)*86400000
 }
 function key(k,now){
  if(now-lastKey>2400)keys=''
  if(!/^[a-z]$/i.test(k))return
  keys=(keys+k.toLowerCase()).slice(-11);lastKey=now
  if(!keys.endsWith('storm'))return
  const prefix=keys.slice(0,-5)
  keys=''
  return ['spring','summer','autumn','winter'].findIndex((name,i)=>prefix.endsWith(name)||(i===2&&prefix.endsWith('fall')))
 }
 // Midpoint displacement preserves a branching channel through its afterglow.
 function channels(x,y,endX,endY,rand){
  const paths=[]
  function trace(x,y,u,v,depth){
   const points=[[x,y]]
   function split(x,y,u,v,n){
    if(!n){points.push([u,v]);return}
    const a=(x+u)*.5+(rand()-.5)*(.42*abs(v-y)+.08*abs(u-x))
    const b=(y+v)*.5+(rand()-.5)*(.4*abs(u-x)+.15*abs(v-y))
    split(x,y,a,b,n-1);split(a,b,u,v,n-1)
   }
   split(x,y,u,v,7-depth)
   paths.push({points,depth})
   if(depth===2)return
   for(let i=0;i<(depth?2:8);i++){
    const [a,b]=points[floor(rand()*points.length*.78)]
    const length=(.14+rand()*.45)*Math.hypot(u-x,v-y)
    trace(a,b,a+(rand()>.5?1:-1)*length*.62,min(.605,b+length*(.22+rand()*.63)),depth+1)
   }
  }
  trace(x,y,endX,endY,0)
  return paths
 }
 function begin(season,autoYear=null){
  if(autoYear!==null)seen.add(autoYear)
  const seed=(Math.random()*4294967296^Math.imul(++serial,2654435761))>>>0
  const rand=generator(seed),dir=rand()<.5?-1:1
  const auto=autoYear!==null,duration=auto?9:22+rand()*4
  const count=auto?3:5+floor(rand()*3),bolts=[]
  for(let i=0;i<count;i++){
   const at=duration*(.209+(.51*(i+rand()*.36)/count))
   const x=.34+rand()*.48,y=.21+rand()*.16
   const power=i===1?1:.48+rand()*.43
   const sky=i!==1&&rand()<.38
   const paths=channels(x,y,sky?x+(x>.6?-.35:.34):x+.16*(rand()-.5),sky?.29+rand()*.13:.614,rand)
   bolts.push({at,x,y,power,sky,paths,sound:at+.35+(1-power)*3.3,heard:false})
  }
  bank=null
  event={seed,season,dir,auto,duration,bolts,t:0,cover:0,rain:0,flash:0,gust:0,
   drops:Array.from({length:950},()=>[rand(),rand(),rand(),rand()])}
  return event
 }
 function end(){bank=surface=event=null}
 function tick(dt,thunder,reduced){
  if(!event)return
  const e=event
  e.t+=dt
  const p=e.t/e.duration
  if(p>=1){end();return}
  e.cover=smooth(p/.216)*smooth((1-p)/.193)
  e.rain=smooth((p-.19)/.21)*smooth((.94-p)/.235)
  e.gust=e.cover*(.72+.16*sin(e.t*1.64)+.12*sin(e.t*3.13))
  e.flash=0;e.bolt=null
  for(const b of e.bolts){
   const age=e.t-b.at
   if(age>=0&&age<.96){
    e.bolt=b
    e.flash=b.power*(reduced?.115*exp(-age*3):exp(-age*5.8))
   }
   if(!b.heard&&e.t>=b.sound){b.heard=true;thunder(b)}
  }
 }
 // Churn several scales of noise into a scalloped shelf, a dark underside,
 // a strip of light below it, and wind-sheared curtains on the far fields.
 function panorama(e){
  const w=1152,h=432,canvas=document.createElement('canvas')
  canvas.width=w;canvas.height=h
  const c=canvas.getContext('2d'),img=c.createImageData(w,h),pix=img.data
  const rand=generator(e.seed),noise=Float32Array.from({length:65536},rand)
  function n(x,y){
   const i=floor(x),j=floor(y),a=i&255,b=(i+1)&255,r=(j&255)*256,s=((j+1)&255)*256
   const f=smooth(x-i),g=smooth(y-j)
   return mix(mix(noise[r+a],noise[r+b],f),mix(noise[s+a],noise[s+b],f),g)
  }
  function fb(x,y){
   return .5*n(x,y)+.26*n(x*2.1+8,y*2.03)+.13*n(x*4.3,y*4.2)+.07*n(x*8.7,y*8.6)+.04*n(x*17,y*17)
  }
  // A layered shelf spans the frame. Correlated horizontal rolls share the
  // same broad arc. Keep the bottom well above the field for every seed.
  const rim=[[212,222,156],[242,199,142],[255,175,107],[205,221,244]][e.season]
  const slate=[[50,79,82],[53,64,91],[69,58,72],[78,96,126]][e.season]
  const bounce=[[118,146,140],[113,126,156],[151,119,111],[152,170,194]][e.season]
  const angle=(rand()-.5)*.25,shift=rand()*5
  for(let i=0;i<w;i++){
   const x=i/w,dx=x-.5
   const low=fb(x*5,32+shift),arc=.61+angle*dx-.42*dx*dx+.12*(low-.5)
   const waves=.06*(fb(x*16,7)-.5)+.018*(fb(x*60,5)-.5)
   const distance=.17+.09*low+.045*sin(x*9+shift)
   for(let j=0;j<h;j++){
    const y=j/h,k=4*(i+j*w)
    const v=y-arc
    // Curl the texture around each lip. Shadow the overhang above each
    // brighter strip to give the cloud bank depth in the flat prairie light.
    const churn=fb(x*9+shift,v*5.3+7)
    const q=fb(x*19+1.9*churn,v*16+3.2*churn)
    const f=fb(x*76+3*q,v*53+3*q)
    const grit=fb(x*166,v*130+6*f)
    const billow=(churn-.5)*.17+(q-.5)*.074+(f-.5)*.045+(grit-.5)*.017
    const edge=v-waves-billow
    const wall=y-min(.713,arc+waves+billow+.035*(fb(x*85,y*20)-.5))
    const cover=smooth(.5-wall*36)
    const upper=edge+distance+.12*(churn-.5)
    const fold=upper+distance*.81+.11*(q-.5)
    const lip=exp(-abs(edge+.065)*16)*.77+exp(-abs(upper)*19)*.82+exp(-abs(fold)*13)*.49
    const recess=.54*exp(-abs(edge+.142)*20)+.4*exp(-abs(upper+.078)*17)
    const texture=(.53*q+.29*f+.12*churn+.06*grit)-.5
    const light=unit(.075+.43*texture+lip*(.51+texture)-recess+.15*(1-y))
    // Slanting curtains of precipitation partially erase the warm horizon.
    const u=x-y*.145+.012*churn
    const sheets=fb(u*8+shift,y*.84+3),streak=fb(u*96,y*1.8)
    const veil=unit(.27+(sheets-.4)*1.82+.4*(streak-.5)+.15*(n(u*320,y*3)-.5))
    const gap=smooth((y-.52)*2.55)*(1-veil*.85)
    const grain=(rand()-.5)*5
    for(let r=0;r<3;r++){
     const cloud=11+r*4+slate[r]*(.24+.34*texture)+bounce[r]*light
     const clear=mix(slate[r]*1.29,rim[r],gap)+17*(streak-.5)+16*(q-.5)
     pix[k+r]=mix(clear,cloud,cover)+grain
    }
    pix[k+3]=255
   }
  }
  c.putImageData(img,0,0)
  return canvas
 }
 function sky(w,h,a,l,reduced){
  const e=event
  if(!e)return null
  if(!bank)bank=panorama(e)
  if(!surface)surface=document.createElement('canvas')
  const k=min(1,1440/w,1000/h)
  w=Math.round(w*k);h=Math.ceil(h*k*.66)
  if(surface.width!==w||surface.height!==h){surface.width=w;surface.height=h}
  const c=surface.getContext('2d'),p=e.t/e.duration
  c.clearRect(0,0,w,h);c.save()
  c.scale(w,h/.66)
  const approach=reduced?.5:smooth(p/.78)
  const scale=1+(a.zoom-1)*.35
  c.translate(.5-a.x*.00005,.604);c.scale(scale,scale);c.translate(-.5,-.604)
  c.save()
  if(e.dir<0){c.translate(1,0);c.scale(-1,1)}
  // Crop at a constant cloud aspect on phones instead of compressing a
  // 3:2 sky into a vertical slit. Sweep a wider part of the bank past it.
  const span=max(1,h/.66*1.54/w)
  const size=(1.21+.23*approach)*span
  const drift=(approach-.5)*.18*span
  c.drawImage(bank,.5-size*.5+drift,-.063+.032*approach,size,.733+.039*approach)
  c.restore()
  c.fillStyle='rgba(6,9,34,'+(.47*unit(.98-l.exposure))+')'
  c.fillRect(-1,-1,3,2)
  // A diffuse pulse from inside the cloud, then a white channel and fine forks.
  const b=e.bolt
  if(b){
   c.save();c.globalCompositeOperation='lighter'
   c.globalAlpha=e.flash
   const aspect=min(1.85,max(1,h/.66*1.35/w))
   c.translate(b.x,0);c.scale(aspect,1);c.translate(-b.x,0)
   const glow=c.createRadialGradient(b.x,b.y,0,b.x,b.y,.33)
   glow.addColorStop(0,'#f0e8ff');glow.addColorStop(.25,'#a696ea98')
   glow.addColorStop(1,'#6875af00')
   c.fillStyle=glow;c.fillRect(0,0,1,.65)
   if(!reduced){
    c.lineJoin=c.lineCap='round'
    c.globalAlpha=min(1,e.flash*2)
    c.scale(1/w,.66/h)
    for(const [weight,color] of [[11,'#6b75ff2b'],[4,'#b39fff77'],[1.6,'#fbfcff']]){
     for(const {points,depth} of b.paths){
      if(depth===2&&weight>2)continue
      c.lineWidth=max(.34,weight*min(w/1090,h/490)*(.48**depth))
      c.strokeStyle=color;c.beginPath()
      c.moveTo(points[0][0]*w,points[0][1]*h/.66)
      for(let j=1;j<points.length;j++)c.lineTo(points[j][0]*w,points[j][1]*h/.66)
      c.stroke()
     }
    }
   }
   c.restore()
  }
  // The leading edge travels across the horizon before the rain arrives.
  if(!reduced&&(p<.27||p>.75)){
   c.globalCompositeOperation='destination-in'
   const x=p<.27?-.55+1.9*smooth(p/.27):-.9+2.45*smooth((p-.75)/.25)
   const from=e.dir>0?x:1-x
   const mask=c.createLinearGradient(from-e.dir*.34,.13,from+e.dir*.34,.5)
   mask.addColorStop(0,p<.27?'#fff':'#fff0')
   mask.addColorStop(1,p<.27?'#fff0':'#fff')
   c.fillStyle=mask;c.fillRect(-1,-1,3,2)
  }
  c.restore()
  return surface
 }
 // The rain core travels with the gust. Hail follows a ballistic arc on
 // impact and bounces once on the lawn before disappearing into the grass.
 function squall(c,w,h,e,k){
  const t=e.t,p=t/e.duration,front=1.95*p-.48
  const x=(e.dir>0?front:1-front)*w
  const slant=-e.dir*.26
  const band=c.createLinearGradient(x-w*.43,h*.55-slant*w*.43,x+w*.43,h*.55+slant*w*.43)
  band.addColorStop(0,'#bbd0de00');band.addColorStop(.52,'#bcd1e546');band.addColorStop(1,'#c1ddee00')
  c.fillStyle=band;c.fillRect(0,0,w,h)
  const burst=smooth((p-.32)/.1)*smooth((.71-p)/.12)
  if(!burst)return
  c.save();c.globalAlpha=burst*.74
  c.lineCap='round';c.strokeStyle='#ebf7ff'
  for(let layer=0;layer<2;layer++){
   c.beginPath();c.lineWidth=(layer?3.1:1.9)*k
   for(let i=layer;i<158;i+=2){
    const [u,v,z,q]=e.drops[i+160]
    const phase=(t*(1.23+q*.46)+v)%1
    const land=h*(.746+.234*z),fall=min(1,phase/.73),bounce=max(0,(phase-.73)/.27)
    const px=((u+e.dir*(fall*.145+bounce*.023)+1)%1)*w
    const py=land*fall-h*(.023+.053*q)*4*bounce*(1-bounce)
    if(abs(px-x)>.46*w)continue
    c.moveTo(px,py)
    c.lineTo(px+e.dir*k*(bounce?1:2.7),py+k*(bounce?1:6.5))
   }
   c.stroke()
  }
  c.restore()
 }
 // Three depths of streaks, then the few drops that stick to the glass.
 function near(c,w,h,reduced){
  const e=event
  if(!e||!e.rain)return
  const snow=e.season===3,t=e.t*(reduced?.24:1),k=min(w/1080,h/720)
  const wind=e.dir*(t*.31+.028*sin(t*3))
  c.save()
  const veil=c.createLinearGradient(0,0,0,h)
  veil.addColorStop(0,'#45577c0a');veil.addColorStop(.61,snow?'#daeaff94':'#97b7c444');veil.addColorStop(1,'#9ab0c300')
  c.globalAlpha=e.rain;c.fillStyle=veil;c.fillRect(0,0,w,h)
  c.lineCap='round'
  for(let layer=0;layer<3;layer++){
   c.beginPath()
   c.lineWidth=max(.55,k*(snow?1.7:1)*(.62+layer*.48))
   c.strokeStyle=snow?'#f1fcff':'#cde3fa'
   c.globalAlpha=e.rain*(snow?.62:.19+layer*.04)*(reduced?.45:1)
   for(let i=layer;i<(reduced?240:870);i+=3){
    const [u,v,q,z]=e.drops[i]
    const speed=(.46+.69*z)*(1+layer*.45)
    const x=((u+wind*speed+(snow?.025*sin(t*3+q*26):0))%1+1)%1*w
    const y=(v+t*speed*(snow?.142:1.05))%1*h
    const len=k*(snow?2+q*5:9+q*17)*speed
    c.moveTo(x,y);c.lineTo(x+e.dir*len*(snow?1.45:.43)*(.5+e.gust),y+len)
   }
   c.stroke()
  }
  if(!snow&&!reduced){
   squall(c,w,h,e,max(.68,k))
   for(let i=870;i<950;i++){
    const [u,v,q,z]=e.drops[i],age=(t*(.13+q*.1)+z)%1
    const x=w*u,y=h*(v+.17*age**4),r=(1.3+q*3.5)*k
    c.globalAlpha=e.rain*.55*smooth(age*9)*smooth((1-age)*5)
    c.fillStyle='#0b1c393e'
    c.beginPath();c.ellipse(x,y,r,r*1.34,0,0,PI*2);c.fill()
    c.strokeStyle='#dcf3ffcc';c.lineWidth=max(.5,r*.34)
    c.beginPath();c.arc(x,y,r,.56,2.5);c.stroke()
    c.fillStyle='#ffffff99'
    c.beginPath();c.arc(x-r*.36,y-r*.62,r*.24,0,PI*2);c.fill()
   }
  }
  c.restore()
 }
 return {begin,end,tick,sky,near,key,target,due,snapshot,restore,get current(){return event}}
})()

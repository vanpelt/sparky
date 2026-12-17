// The small visitors are built around joint positions in local coordinates.
// Keep their gestures separate from the accelerated day and calendar clocks.
const Yard=(()=>{
 const {sin,cos,PI,max,min,abs,pow}=Math
 const unit=x=>min(1,max(0,x)), smooth=x=>unit(x)**2*(3-2*unit(x))
 const between=(x,y,t)=>x+(y-x)*t
 let c,keys='',lastKey=0,ghost=-1,play=-1,dogSpot=null,fireTime=-1
 let dog=-1,trick=-1,visitLength=0,quiet=0
 let flight=-1,flock=0,flightType=0,flightRate=1
 let seasonKey='',delay=0,birdClock=0
 let closePass=false,fast=false
 const visited=new Set(),passed=new Set()
 function restore(state){
  for(const id of state?.visited||[])visited.add(id)
  for(const id of state?.passed||[])passed.add(id)
  trick=state?.trick??-1
  birdClock=state?.birdClock||0
 }
 function snapshot(){return {visited:[...visited],passed:[...passed],trick,birdClock}}
 function reset(){
  keys='';ghost=play=fireTime=dog=flight=-1
  dogSpot=null;birdClock=0;quiet=0
 }
 function invite(automatic=false){
  dog=0;play=-1;dogSpot=null
  trick=(trick+1)%4
  visitLength=automatic?4.7:6.4
 }
 function summon(){ghost=0}
 function key(k,now){
  if(now-lastKey>2200)keys=''
  if(k.length!==1)return false
  keys=(keys+k.toLowerCase()).slice(-6);lastKey=now
  if(keys.endsWith('coco'))invite()
  else if(keys==='smokey')summon()
  else return false
  keys='';return true
 }
 function tap(x,y){
  if(!dogSpot||Math.hypot(x-dogSpot.x,y-dogSpot.y)>dogSpot.r)return false
  play=0;visitLength=max(visitLength,dog+3.1);return true
 }
 // Winter spans two calendar years. Track visits by that winter's December.
 function schedule(dt,date,a,l,rate,playing){
  const id=(date.getUTCFullYear()-(date.getUTCMonth()<2?1:0))+'-'+a.season
  if(seasonKey!==id){
   delay=seasonKey?1.2:6
   seasonKey=id
  }
  if(!visited.has(id)&&dog<0&&quiet<=0&&ghost<0&&(delay-=dt)<=0){
   visited.add(id);invite(true)
  }
  if(!playing)return
  // The stored clock counts quarter hours. Leave room between flights at high speed.
  birdClock+=dt*min(4,rate)
  if(birdClock>=16-1e-8){
   birdClock=max(0,birdClock-16)
   if(l.delta>=0&&flight<0){
    // Stagger opportunities across the years. Never queue a flyby behind
    // another visitor or repeat it when someone revisits the same season.
    const cropYear=date.getUTCFullYear()-(date.getUTCMonth()<2?1:0)
    closePass=(cropYear+a.season)%2===1&&!passed.has(id)&&dog<0&&ghost<0&&l.delta>20
    if(closePass)passed.add(id)
    fast=rate>8;flight=0;flightRate=min(closePass?1.6:4,max(1,Math.sqrt(rate)))
    flightType=l.delta<100?0:[0,a.season===3?3:2,1,3][flock%4]
    flock++
   }
  }
 }
 function tick(dt){
  const active=ghost>=0||play>=0||fireTime>=0||dog>=0||flight>=0
  if(ghost>=0&&(ghost+=dt)>9.5)ghost=-1
  if(play>=0&&(play+=dt)>3.25)play=-1
  if(fireTime>=0&&(fireTime+=dt)>15)fireTime=-1
  if(flight>=0&&(flight+=dt*flightRate)>3.45)flight=-1
  quiet=max(0,quiet-dt)
  if(dog>=0&&(dog+=dt)>visitLength){dog=play=-1;dogSpot=null;quiet=6}
  return active
 }
 function frame(x,y,r=0,s=1,d=1){
  c.save();c.translate(x,y);c.rotate(r);c.scale(s*d,s)
 }
 function dot(x,y,w,h,color,r=0){
  c.fillStyle=color;c.beginPath();c.ellipse(x,y,w,h,r,0,PI*2);c.fill()
 }
 function path(d,color){
  c.fillStyle=color;c.fill(new Path2D(d))
 }
 function arc(x,y,u,v,j,k,w,color){
  c.beginPath();c.moveTo(x,y);c.quadraticCurveTo(u,v,j,k);c.lineWidth=w;c.strokeStyle=color;c.stroke()
 }
 function line(x,y,u,v,w,color){arc(x,y,(x+u)*.5,(y+v)*.5,u,v,w,color)}
 function halo(x,y,r,color){
  const g=c.createRadialGradient(x,y,0,x,y,r)
  g.addColorStop(0,color);g.addColorStop(1,color.slice(0,7)+'00')
  dot(x,y,r,r,g)
 }
 // Draw locks in a stable order so the fur stays attached to each moving joint.
 function tuft(x,y,w,h,colors,count){
  dot(x,y,w,h,colors[0])
  for(let i=0;i<count;i++){
   const a=i*2.4,u=cos(a),v=sin(a),l=.62+.39*sin(i*17.56)**2
   const px=x+u*w*l,py=y+v*h*l
   arc(px-u*6,py-v*7,px+u*3,py+v*4,px+u*4+sin(i)*3,py+v*3+3,
    1.1+(i%3)*.59,colors[1+(i%(colors.length-1))])
  }
 }
 function coco(t,x,y,s,w,light){
  // Trot in, do one trick, turn and follow the leash home.
  const arrive=smooth(t/1.04),leave=smooth((t-visitLength+1.13)/1.13)
  const walk=sin(PI*arrive)+sin(PI*leave)
  const turn=smooth((t-visitLength+1.36)/.31)
  const action=play>=0?play:max(0,t-1.05)
  const kind=play>=0?0:trick
  const beat=unit(action/2.24)
  const pulse=sin(PI*beat)
  const bow=kind===0?smooth(action/.48)*(1-smooth((action-.94)/.3)):0
  const hops=kind===1?2:1
  const spring=unit((action-(kind===0?1.08:.24))/(hops*.61))*hops
  const u=spring%1
  const jump=kind<2?4*u*(1-u):0
  const perk=sin(t*2)*.08+(kind===2?.59*sin(beat*PI*3):.27*sin(action*3))*pulse
  const sniff=kind===3?pulse*(.8+.2*cos(action*13)):0
  const bounce=22*jump+1.2*sin(t*2)+walk*abs(sin(t*11))*5
  const wag=sin(t*(kind===2?14:9)+action*2.2)
  x=between(w+88*s,x,arrive*(1-leave))-s*(jump*12+sniff*17)
  const facing=1-2*turn
  dogSpot=arrive===1&&turn===0?{x:x-5*s,y:y-43*s-bounce*s,r:max(30,60*s)}:null
  frame(x,y,0,s)
  c.globalAlpha=light
  dot(5,0,62-jump*16,7,'#100d20a0')
  const chest=-46-bounce+bow*20+sniff*13
  const length=(w-x)/s+20
  arc(-14*facing,chest,length*.48,7+36*bow,length,42,3.5,'#3e1725')
  arc(-14*facing,chest,length*.48,7+36*bow,length,42,1.9,'#e66a6c')
  c.scale((facing<0?-1:1)*(.64+.36*abs(facing)),1)
  frame(39,-41-bounce-bow*7,.39*wag-.08)
  arc(0,4,33,-24,12,-36,12,'#635961')
  arc(1,0,25,-22,11,-32,6,'#bd9776')
  for(let i=0;i<8;i++)arc(5,-5,27+i,-29,8-i*.7,-36+i,1.6,i%2?'#f2d092':'#d6ac76')
  c.restore()
  const gold=['#d99c58','#ffe1a0','#bf824c','#edbf7c','#f3ce96']
  const dark=['#494450','#887977','#393441','#706665','#a38c78']
  for(let i=0;i<4;i++){
   const front=i>1,stride=walk*sin(t*17+((i===0||i===3)?0:PI))
   const foot=(front?-21-bow*21:34)+(i%2?4:-8)+stride*11
   const root=front?-15:27
   line(root,front?chest+6:-32-bounce,foot,-7-bounce,12,i%2?'#be884f':'#885e43')
   dot(foot-3,-5-bounce,9,5.4,gold[0]);dot(foot-6,-4-bounce,6.5,3.2,gold[3])
   for(let j=0;j<4;j++)line(foot-9+j*3,-7-bounce,foot-11+j*3,-2-bounce,1.3,gold[j])
  }
  frame(8,-38-bounce+7*bow,-bow*.38)
  tuft(0,0,39,21,dark,110)
  for(let i=0;i<24;i++){
   const u=sin(i*16.7)*29
   arc(u,-16+cos(i)*5,u-9,-5,u+3,8+sin(i)*7,1.7,dark[1+i%4])
  }
  c.restore()
  tuft(-16,chest+8,16,15,gold,24)
  line(-34,chest-4,-5,chest,6,'#ce4355')
  dot(-19,chest+4,4.3,5.3,'#ffce67')
  frame(-24-bow*6-sniff*10,chest-19+sniff*26,perk+bow*.19-.4*sniff)
  for(const d of [-1,1]){
   frame(20*d,-4,-.24*d,1,d)
   path('M-11 -17 Q4 -23 17 -3 Q19 9 6 15 Q2 1 -11 -17Z','#c68c51')
   for(let j=0;j<10;j++)arc(-9+j,-16,8+j,-8,7+j*.78,11-j*.88,2.2,gold[1+j%4])
   c.restore()
  }
  tuft(0,-2,24,20,gold,64)
  for(let i=0;i<14;i++){
   const d=i%2?1:-1
   arc(0,-21+i*.43,d*(15+i*.6),-23,d*(18+i*.33),-6+i*.3,1.8,gold[1+i%4])
  }
  const blink=t%4.7>4.57
  for(let d of [-1,1]){
   dot(d*11,0,6.5,6,'#aa6e3e')
   dot(d*11,0,5.4,blink?.9:5.7,'#191521')
   if(!blink)dot(d*11-1.1,-2,1.65,1.65,'#fffbf2')
  }
  dot(0,14,7,6,'#512c32')
  dot(1,18,4,5.5+1.2*sin(t*8),'#fb8e88')
  for(let d of [-1,1])tuft(d*7,11,8.7,6.7,['#ffdb9f','#f9d190','#fff0be','#eabc81'],14)
  dot(0,7,6.1,4.7,'#241d24');dot(-1.2,5.5,2.1,1,'#a7a2a1')
  c.restore();c.restore()
 }
 // Flight profiles. The crest and black mask distinguish the cardinals.
 const plumage=[
  ['#e42d24','#a11923','#ff6835','#301727'],
  ['#c59068','#a34035','#ff7139','#47272b'],
  ['#f3d041','#322637','#e99443','#272031'],
  ['#efdebc','#565265','#322a37','#282134']
 ]
 function songbird(x,y,s,d,t,type){
  const [body,wing,bill,mask]=plumage[type],cardinal=type<2
  frame(x,y,-.1*d,s*(cardinal?1:.83),d)
  frame(0,-11,.19)
  frame(-9,1,sin(t*9)*.07)
  path('M2 -4 L-26 9 L-24 13 L4 3Z',wing)
  line(0,-2,-25,10,1.6,body);c.restore()
  dot(0,0,15,10,body,-.28)
  dot(4,4,9,5,type===3?'#fff8df':body)
  frame(10,-9,0)
  if(cardinal)path('M-10 2 L-9 -15 L-4 -11 L-4 -15 L5 -7Z',body)
  dot(0,0,9,8.7,body)
  if(type===3)dot(0,-4,9,5,mask)
  if(type!==2)dot(5,2,5.3,6.4,mask,-.43)
  else dot(4,-4,5.2,4.6,mask)
  path('M7 -2 L16 1 L7 4Z',bill)
  dot(3,-1.5,2.1,2.1,'#18141b');dot(3.7,-2.2,.76,.76,'#fffde8')
  c.restore()
  frame(-2,-3,sin(t*26)*.89+.26)
  path('M7 0 Q-3 -17 -31 -9 Q-22 -1 -9 4 Q4 7 7 0Z',wing)
  for(let j=0;j<4;j++)line(-6,-6+j*2,-26+j*3,-8+j*2,1,body)
  c.restore();c.restore();c.restore()
 }
 // A cardinal banks at the tree and comes across the kitchen window. The
 // far and near wings have independent strokes, with a short glide at the glass.
 function cardinalWing(t,near,far){
  const flap=sin(2*PI*3.94*t+(far?.48:0))
  const glide=smooth((near-.37)/.6)
  const extension=between(flap,far?.98:-.92,glide)
  const up=extension<0?-1:1
  const spread=.18+.82*abs(extension)
  frame(far?3:-5,-4,up*(far?.57:.19)+.14*cos(t*21),far?.82:1)
  c.scale(1,up*spread)
  const quill=far?'#602039':'#8d2030'
  path('M13 -1 Q5 -32 -50 -43 Q-47 -14 -21 -2 Q-7 5 13 -1Z',quill)
  // Overlapping primary feathers sweep back towards the tail on the upstroke.
  for(let j=0;j<9;j++){
   const x=-42-13*sin(j*.36)-j*.32,y=-47+j*4.85
   const a=j/8
   arc(-6,-9,-21-9*a,-24+16*a,x,y,6.6,far?'#542137':'#66203a')
   arc(-6,-10,-21-9*a,-24+16*a,x+1,y,4.9,far?'#822438':'#a52334')
   arc(-8,-10,-21-9*a,-24+16*a,x+3,y-1,.85,far?'#b4413e':'#ed5542')
  }
  path('M13 1 Q13 -23 -32 -37 Q-32 -10 -18 -3 Q-9 8 13 1Z',far?'#932232':'#d82c29')
  for(let j=0;j<6;j++)arc(2,-7,-12,-15,-28+j,-30+j*5,2.3,far?'#a93738':'#f1462e')
  arc(11,-5,5,-24,-30,-37,1.3,far?'#dc6440':'#ff8954')
  c.restore()
 }
 function cardinal(x,y,scale,dir,t,near,angle){
  frame(x,y,angle,scale,dir)
  cardinalWing(t,near,true)
  frame(-15,4,.08*sin(t*10)+.22*near)
  for(let j=0;j<4;j++){
   const v=5+j*3
   line(-3,0,-55+j*2,v,5.2,j%2?'#9c2532':'#c43132')
   line(-7,-1,-54+j*2,v-1,.8,'#ed6041')
  }
  c.restore()
  arc(-7,7,-9,12,-17,12,1.5,'#582334')
  arc(-13,11,-18,10,-21,14,1.2,'#45243a')
  path('M-38 7 Q-25 -10 -7 -12 Q9 -17 19 -9 Q25 12 8 15 Q-5 18 -19 10Z','#c3222d')
  path('M-23 6 Q9 15 22 -5 Q19 16 4 15 Q-9 15 -23 6Z','#fa4a2d')
  for(let j=0;j<11;j++)arc(j*2-8,9,j*2-7,11,j*2-11,12,1.1,'#ff935957')
  frame(18,-8,-.06)
  path('M-15 1 Q-12 -10 -17 -27 L-9 -18 L-11 -24 Q0 -18 7 -10 Q14 -4 9 6 Q1 15 -9 10Z','#e92c21')
  arc(-11,-23,2,-16,8,-8,1.4,'#ff9353')
  path('M11 -4 Q4 -9 -4 -5 Q-11 1 1 14 L4 10 L5 13 L12 5Z','#271b29')
  path('M8 -4 L20 1 L8 5 L6 1Z','#ff7426')
  path('M8 -4 L20 1 L8 0Z','#ffc575')
  line(8,1,19,1,.72,'#992e26')
  dot(1,-2,2.96,3.12,'#9d543a')
  dot(1,-2,2.58,2.7,'#150f1c')
  dot(1.69,-2.9,.91,.87,'#fff4da')
  c.restore()
  cardinalWing(t,near,false)
  c.restore()
 }
 function windowPass(w,h,a,anchor,scale){
  const t=flight
  const u=unit((t-1.48)/1.97),incoming=unit(1-t/1.48)
  const near=smooth(u/.51)/(1+pow((u-.58)*6.4,2))
  const camera=scale*(.56+near*1.95)
  const x=anchor+(w+76-anchor)*incoming**1.7+w*1.84*u**2.4-a.x*camera*near
  const y=h*(.411-.13*incoming+.13*sin(u*PI)-.21*u+.014*sin(t*9))-a.y*camera
  const size=(scale*(.38+.34*(1-incoming))+near*min(w/585,h/366))*a.zoom
  const turn=2*smooth((t-1.36)/.24)-1
  const dir=(turn<0?-1:1)*(.38+.62*abs(turn))
  const bank=dir*(.18*sin(7*t)-.27*u)
  cardinal(x,y,size,dir,t,near,bank)
 }
 // A low approach, a dart under the branches and a climb back out of view.
 function flit(w,h,a,l){
  if(flight<0)return
  const visible=(fast?.58:0)+(fast?.42:1)*smooth((l.delta+12)/26)
  const scale=max(.43,min(h/970,w/1340))
  const treeX=w*.5+(-w*.34-a.x*scale*.74)*a.zoom
  const anchor=max(.085*w,treeX)
  if(closePass){
   c.save();c.globalAlpha=visible
   windowPass(w,h,a,anchor,scale)
   c.restore();return
  }
  const trail=flightType===0&&flock%3===1
  c.save()
  c.globalAlpha=visible
  for(let i=0;i<=(trail?1:0);i++){
   const t=flight-i*.29
   if(t<0||t>3.15)continue
   const away=t>1.83
   const f=away?smooth((t-1.83)/1.32):1-smooth(t/1.83)
   const x=between(anchor,w+55,f)+sin(t*10)*w*.009
   const y=h*(.44-(away?.31:.17)*f-.032*sin(4*PI*f)+.03*i)+cos(t*14)*6*scale
   songbird(x,y,scale*(1.04-.55*f),away?1:-1,t,i?1:flightType)
  }
  c.restore()
 }
 // SMOKEY. Four stiff paws, a slow roll, a wink, a drop and an unhurried exit.
 function apparition(t,w,h,s,ground){
  const rise=smooth(t/2.45),roll=smooth((t-2.48)/.92)
  const drop=unit((t-4.82)/.84),land=unit((t-5.66)/.43)
  const walk=max(t-6.09,0),stride=walk*9
  const x=w*.615+(w*.385+140*s)*pow(unit(walk/3.27),1.18)
  const lift=(h*.324)*(rise-drop*drop)+sin(t*3.5)*4*rise*(1-drop)
  const bounce=4*land*(1-land)*10
  const squash=1-.18*sin(PI*unit((t-5.66)/.19))
  const y=ground+53*s*(1-rise)-lift-s*(36*squash+bounce+(walk?3*abs(sin(stride)):0))
  const waking=smooth((t-2.44)/.91)
  const fur='#9997a6',ink='#464354',lit='#d3d3dd'
  c.save()
  c.beginPath();c.rect(0,0,w,ground+4*s);c.clip()
  dot(x,ground,56*s*(1-.38*rise*(1-drop)),6*s,'#0d0b214d')
  c.globalAlpha=unit(t*2)*(.66+.34*waking)
  if(t<3.55){
   halo(x,y,s*122,'#d6edff88')
   for(let i=0;i<22;i++){
    const d=(i*.618+t*.48)%1
    dot(x+s*(sin(i*57)*61+7*sin(t*3+i)),y+(ground-y)*d,s*(2-d),s*(2-d),'#fffaff9a')
   }
  }
  frame(x,y,PI*(1-roll),s)
  c.scale(1,squash)
  const tail=smooth((t-3)/1.1)
  arc(-28,1,-63+cos(t*4)*9*tail,3,-67+sin(t*3)*7*tail,-6-42*tail,10,fur)
  arc(-66+sin(t*3)*7*tail,-6-42*tail,-71+sin(t*3)*7*tail,-11-44*tail,-65+sin(t*3)*7*tail,-17-44*tail,9,lit)
  for(let i=0;i<4;i++){
   const front=i>1,near=i%2
   const u=(front?23:-23)+(near?5:-5)
   const step=walk>0?sin(stride+(front===!!near?0:PI)):0
   const dy=walk>0?max(0,cos(stride+(front===!!near?0:PI)))*9:0
   const color=near?fur:'#727184',v=u+step*13
   arc(u,4,u+step*4+(front?-2:2)*waking,22,v,32-dy,9,color)
   dot(v+2,33-dy,6.4,3.9,lit)
  }
  dot(0,0,38,17,fur)
  dot(1,7,28,9,'#bcbcc6')
  for(let u=-20;u<22;u+=11)arc(u,-14,u+1,-8,u+4,-6,3.4,'#777687')
  frame(31,-11+2*sin(t*2)*waking,roll*.15-.27*smooth((t-4.1)/.6))
  for(let d of [-1,1]){
   frame(0,0,0,1,d)
   path('M5 -12 L18 -24 L18 -3Z',fur)
   path('M9 -12 L16 -19 L16 -7Z','#e5a9b3');c.restore()
  }
  dot(0,0,20,17,fur)
  for(let d of [-1,1]){
   dot(d*5,7,7,5,lit)
   const shut=d===1?smooth((t-3.7)/.13)*(1-smooth((t-4.12)/.14)):0
   const eye=waking*(1-shut)
   if(eye<.14)arc(d*8-4,0,d*8,-3,d*8+4,0,2.2,ink)
   else{
    dot(d*8,-1,4.7,5*eye,'#e0ee88')
    dot(d*8+walk*.52,-1,1.8,4.5*eye,'#282135')
    dot(d*8+1,-2,1.15,eye,'#fff')
   }
   for(let j=0;j<3;j++)line(d*9,6+j,d*25,2+j*5,1,'#fffaee')
  }
  path('M-4 4 L4 4 L0 8Z','#995766')
  arc(-4,9,1,13,6,8,1.4,ink)
  c.restore();c.restore();c.restore()
 }
 const shells=[[.61,.26,'#ff765e'],[.83,.33,'#79c8ff'],[.72,.21,'#ffe397'],[.55,.37,'#f7f0d3'],[.88,.26,'#ff8886'],[.67,.3,'#95cbff'],[.79,.18,'#ffe094']]
 function fireworks(t,w,h){
  const scale=min(h,w*1.04)
  c.save();c.globalCompositeOperation='lighter'
  for(let i=0;i<shells.length;i++){
   const [ox,oy,color]=shells[i],age=(t+12-i*1.56)%12
   const x=w*ox,y=h*oy
   if(age>3.5)continue
   if(age<.78){
    const f=1-(1-age/.78)**2
    const px=x+.025*w*(1-f),py=between(h*.589,y,f)
    line(px,py,px+1,py+scale*.042,1.4,'#ffe6ad88')
    halo(px,py,scale*.016,'#ffe8abca');continue
   }
   const b=age-.78
   halo(x,y,scale*(.06+b*.085),color+Math.round(95*Math.exp(-2.4*b)).toString(16).padStart(2,'0'))
   for(let j=0;j<94;j++){
    const theta=j*2.39996+i*23
    const radius=scale*(.066+.084*abs(sin(j*28.63)))
    const speed=radius*(1-Math.exp(-b*1.64))
    const tail=radius*(1-Math.exp(-max(0,b-.101)*1.64))
    const vx=cos(theta),vy=sin(theta),px=x+speed*vx,py=y+speed*vy+scale*.032*b*b
    c.globalAlpha=unit((2.3-b+sin(j)*.36)*.87)*(.72+.28*sin(j*731+t*14))
    line(x+tail*vx,y+tail*vy+scale*.032*max(0,b-.101)**2,px,py,max(.85,scale*.0016),j%5?color:'#fff4d3')
    dot(px,py,1.1,1.1,'#fff7d9')
   }
   c.globalAlpha=1
  }
  c.restore()
 }
 // Rockets, sparks and halos share one transparent sky layer. Both
 // renderers draw it behind the scenery, including gaps in the leaves.
 let skyCanvas
 function sky(a,w,h,ratio){
  if(!a.scene.fourth||a.minute<1290||a.minute>=1440){skyCanvas=null;return null}
  if(!skyCanvas)skyCanvas=document.createElement('canvas')
  const sw=Math.ceil(w*ratio),sh=Math.ceil(h*.66*ratio)
  if(skyCanvas.width!==sw||skyCanvas.height!==sh){skyCanvas.width=sw;skyCanvas.height=sh}
  c=skyCanvas.getContext('2d')
  c.clearRect(0,0,sw,sh);c.save();c.lineCap='round'
  c.scale(sw/w,sh/(h*.66))
  c.translate(w*.5,h*.604);c.scale(a.zoom,a.zoom)
  c.translate(-w*(.5+a.x*.00005),-h*.604)
  fireworks((fireTime>=0?fireTime:a.elapsed)+1.47,w,h)
  c.restore()
  return skyCanvas
 }
 function paint(ctx,a,l,w,h){
  c=ctx;c.save();c.lineCap='round'
  flit(w,h,a,l)
  const scale=min(w/1300,h/830)
  const pet=max(.42,min(h/940,w/1460))
  const narrow=w<940&&h>560
  const floor=narrow?min(.802*h,h-188):h<=560?min(h*.843,h-87):h*.843
  const dogX=w*.827-a.x*scale*.55
  if(dog>=0)coco(dog,w*.5+(dogX-w*.5)*a.zoom,h*.604+(floor-a.y*scale*.55-h*.604)*a.zoom,
   pet*.91*a.zoom,w,.38+.62*unit(l.exposure*1.22))
  if(ghost>=0)apparition(ghost,w,h,max(.62,min(h/700,w/902)),min(h*.80,h-(h<=560?89:194)))
  c.restore()
 }
 return {paint,sky,key,tick,tap,reset,restore,snapshot,schedule,summon,invite,show(){fireTime=0}}
})()

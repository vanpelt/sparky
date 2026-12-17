// Paint a repeatable cut-paper stage in a common 2048 x 1152 coordinate system.
// Bleed is reserved for camera travel, with one transparent texture per distance.
const World = (() => {
 const W=2560,H=1440,L=-256,R=2304,ground=694
 let ctx,seed,season,corn,blue,grazing
 const rand=()=>((seed=Math.imul(seed,1664525)+1013904223>>>0)/4294967296)
 const n=(a,b)=>a+rand()*(b-a), pick=a=>a[Math.floor(rand()*a.length)]
 const {sin,cos,sqrt,PI}=Math
 function ellipse(x,y,w,h,c,a=0) {
  ctx.fillStyle=c;ctx.beginPath();ctx.ellipse(x,y,w,h,a,0,2*PI);ctx.fill()
 }
 function line(x,y,u,v,w,c){
  ctx.strokeStyle=c;ctx.lineWidth=w;ctx.beginPath();ctx.moveTo(x,y);ctx.lineTo(u,v);ctx.stroke()
 }
 function shape(points,c){
  ctx.beginPath();ctx.moveTo(...points[0]);for(let i=1;i<points.length;i++)ctx.lineTo(...points[i])
  ctx.closePath();ctx.fillStyle=c;ctx.fill()
 }
 function path(d,c){ctx.fillStyle=c;ctx.fill(new Path2D(d))}
 function grad(y,y2,...colors){
  const g=ctx.createLinearGradient(0,y,0,y2)
  colors.forEach((c,i)=>g.addColorStop(i/(colors.length-1),c));return g
 }
 function fill(x,y,w,h,c){ctx.fillStyle=c;ctx.fillRect(x,y,w,h)}
 function tower(x,y){
  ctx.save();ctx.translate(x,y)
  const metal=ctx.createLinearGradient(-47,0,47,0)
  const colors=blue?['#416482','#479ec6','#62c9e8','#aae4ed','#ffedc7']:['#837f96','#b4bccc','#eae7de','#fff2d7','#fffbd7']
  colors.forEach((v,i)=>metal.addColorStop([0,.28,.67,.91,1][i],v))
  // One pedestal flowing into a rounded, painted bowl.
  path('M-18 0 Q-8 -9 -8 -41 L-8 -114 H8 V-41 Q8 -9 18 0Z',blue?'#5289ac':'#ac9faa')
  path('M0 -110H8V-41Q8 -9 18 0H5Q0 -12 0 -36Z',blue?'#81cce1':'#ede4d9')
  path('M6 -109H8V-41Q8 -9 18 0H13Q6 -12 6 -43Z','#ffe6ad')
  fill(-21,-3,42,4,'#645568')
  fill(-1,-199,1.6,17,'#695364');fill(-6,-187,12,5,colors[0])
  ellipse(0,-145,47,41,metal)
  path('M-47 -144 Q-44 -112 -1 -113 Q31 -111 46 -139 Q41 -105 0 -104 Q-44 -104 -47 -144Z','#22345159')
  path('M-29 -174 Q-9 -195 21 -180 Q-5 -185 -29 -174Z','#fff9dc96')
  // A softly shadowed seam follows the curvature of the tank.
  path('M-47 -145 Q0 -139 47 -145 L47 -141 Q0 -135 -47 -141Z','#1627436b')
  path('M-47 -146 Q0 -140 47 -146 L47 -143.6 Q0 -137.6 -47 -143.6Z','#fffdf1')
  path('M-29 -141 L-27 -141 Q-28 -131 -29 -141Z','#23345451')
  for(let i=-9;i<=9;i+=3)line(i,-191,i,-185,.8,'#745768')
  line(-9,-191,9,-191,.85,'#665268')
  ctx.restore()
 }
 function town(){
  seed=803
  for(let pass=0;pass<3;pass++){
   const base=ground+pass*6
   const color=['#826579','#695469','#4c4056'][pass]
   fill(L,base,R-L,48,color)
   for(let i=L;i<R;i+=n(2,9)){
    const h=n(3,16)+sin(i*.019+pass)*5+sin(i*.044)*3+Math.max(0,(i-1650)/10)*n(.6,1)
    for(let j=0;j<14;j++){
     const a=n(0,6.28),r=rand()*h*.6
     ellipse(i+cos(a)*r,base-h*.45+sin(a)*r,n(2,6),n(2,7),color)
    }
   }
   if(pass===0){
    for(let i=0;i<35;i++){
     let x=n(L,R),w=n(8,44),h=n(9,21)
     fill(x,ground-h,w,h,'#9f797b')
     shape([[x-2,ground-h],[x+w*.35,ground-h-6],[x+w,ground-h-6],[x+w+3,ground-h]],'#5c5066')
    }
    tower(822,700)
    // The narrow bank of lights beyond the field.
    line(1094,698,1094,578,1.9,'#6a5464')
    for(let j=-2;j<3;j++)fill(1092+j*4,576,3.7,6,'#725f6b')
   }
  }
  for(let j=0;j<8;j++){
   let x=1290+j*46
   fill(x,692,34,12,'#b78c81')
   shape([[x-3,692],[x+6,685],[x+27,685],[x+37,692]],season===3?'#e1d0ce':'#644c58')
  }
 }
 const crops=[
  ['#c6c274','#97a355','#5d7849','#394841','#243436'],
  ['#c8b55d','#a59646','#667037','#40492d','#282d30'],
  ['#ffc572','#dc893d','#ac592c','#703930','#412734'],
  ['#ffe3da','#dcc6cf','#beb4d0','#9893b6','#625f84']]
 function field(){
  seed=2823
  const pal=crops[season], snow=season===3
  fill(L,707,W,620,grad(700,1010,...pal))
  for(let k=0;k<3600;k++){
   let x=n(L,R),y=n(708,904)
   ellipse(x,y,n(3,140),n(.2,1.7),pick(snow?['#7e7a9f20','#fff3eb33']:['#faad581b','#4b303411']),.007*sin(x))
  }
  if(snow){
   for(let i=0;i<950;i++){let x=n(L,R),y=n(719,882);line(x,y,x+n(-3,4),y-n(2,11),.9,'#77587566')}
   return
  }
  if(grazing)pasture()
  else if(corn)cornRows()
  else soybeanRows()
 }
 // Cattle are on the field plane, behind the wires and in front of the stubble.
 function cattle(x,y,size,dir,hide,patch,down){
  ctx.save();ctx.translate(x,y);ctx.scale(size*dir,size)
  ellipse(-4,0,38,3.6,'#321f3c48')
  const dark='#332337'
  for(let [u,v,c] of [[-19,-26,dark],[13,10,dark],[19,23,hide],[-22,-16,hide]]){
   shape([[u-5,-23],[u+4,-23],[v+1,-11],[v+2,0],[v-2,0],[v-4,-10]],c)
   line(v-2,-1,v+2,-1,2.6,dark)
  }
  path('M-29 -35 Q-24 -44 -14 -41 L15 -40 Q29 -43 31 -31 L25 -18 Q11 -10 -12 -16 Q-29 -13 -29 -35Z',hide)
  if(patch){
   path('M-18 -41 Q-14 -23 -21 -18 L-12 -16 Q-1 -12 0 -15 Q-9 -27 1 -29 Q10 -32 9 -40Z','#e7d2b6')
   ellipse(11,-21,5,6,'#e7d2b6')
  }
  line(-28,-34,-32,-12,1.7,hide);ellipse(-32,-11,1.8,4,dark)
  ctx.save();ctx.translate(22,-32);ctx.rotate(down?.94:-.19)
  path('M-4 -6 Q1 -11 14 -6 L15 6 L-7 11Z',hide)
  ellipse(15,1,7,8,hide)
  ellipse(19,6,4.5,7.5,patch?'#ffebcf':hide,-.53)
  ellipse(22,12,4.4,2.8,patch?'#b77967':dark,-.32)
  ellipse(10,-5,5,2.4,hide,.6);ellipse(19,-6,4,2.1,hide,-.8)
  ellipse(18,0,1,1,dark);ctx.restore()
  line(-21,-41,14,-40,1.1,'#ffca925e')
  ctx.restore()
 }
 function pasture(){
  for(let i=0;i<5600;i++){
   const x=n(L,R),y=n(710,916),h=(y-690)*n(.02,corn?.105:.06)
   line(x,y,x+n(-4,3),y-h,n(.7,1.5),pick(['#7b54316e','#4a384251','#ffdf947c']))
  }
  const herd=[[520,739,.61,1,1],[581,742,.74,1,0],[892,753,.84,-1,2],[1270,746,.69,1,0],
   [1329,747,.65,-1,2],[1460,760,.88,1,0],[727,778,1.02,-1,1],[1087,773,1.06,1,0],[1181,791,.78,-1,2],[1650,785,1,1,1]]
  herd.forEach(([x,y,z,d,h],i)=>cattle(x,y,z,d,['#372839','#763727','#493138'][h],h===2,i%4!==1))
 }
 function cornRows(){
  const green=season===1
  const palette=green?['#41462a','#58652a','#889735','#b4ba55','#f6df89']:['#7d3925','#a95628','#cd7931','#efac4e','#ffe3a5']
  // Break the skyline with tassels. Long blades curve out and droop from each node.
  for(let row=0;row<8;row++){
   const z=row/7
   for(let x=L;x<R;x+=n(5,10)+z*6){
    const base=740+z*196+n(-9,9),height=(44+z*137)*n(.8,1.22)
    const tip=base-height,lean=n(-.095,.095),u=x+height*lean
    const c=palette[Math.floor(rand()*2.7)]
    line(x,base,u,tip,1+2.9*z,c);line(x+1,base,u+1,tip,.8,palette[3])
    for(let m=0;m<7;m++){
     const side=m%2===0?1:-1,f=.17+m*.102
     const b=base-height*f,q=x+height*f*lean,len=(.19+rand()*.17)*height
     const v=b-len*n(.35,.86),end=q+len*side,edge=v+len*n(.08,.48)
     const leaf=pick([c,palette[1],palette[2],palette[3]])
     ctx.beginPath();ctx.moveTo(q,b);ctx.quadraticCurveTo(q+side*len*.6,v-len*.16,end,edge)
     ctx.quadraticCurveTo(q+side*len*.65,v+len*.12,q,b+height*.085);ctx.fillStyle=leaf;ctx.fill()
     line(q,b,q+side*len*.49,v+len*.21,.65,palette[3])
    }
    if(z>.47)ellipse(x+lean*height*.52+6,base-height*.54,3.4,14,palette[3],.42)
    for(let j=-2;j<=2;j++){
     const top=tip-(15+z*13)*(1-Math.abs(j)*.24)
     line(u,tip+6,u+j*(3+z*2),top,1.2,palette[3])
     line(u+j*2,tip-4,u+j*(3+z*2),top,1.45,palette[4])
    }
   }
  }
 }
 function soybeanRows(){
  const palette=season===1?['#36492b','#567327','#839c36','#aabe4e','#d9db73']:['#704233','#94582d','#bd702b','#db9337','#f6bd5a']
  for(let i=0;i<6800;i++){
   const z=i/6800,x=n(L,R),y=726+z*202+n(-5,5),h=n(.7,1.24)*(16+z*52)
   const r=2+6*z
   line(x,y,x,y-h,1.2,palette[0])
   for(let j=0;j<3;j++){
    let u=x+(j-1)*r*1.5,v=y-h+(j===1?0:r*1.5)
    ellipse(u,v,r*1.55,r*.81,palette[Math.floor(rand()*3.25)],(j-1)*.7)
    ellipse(u,v-r*.45,r*1.3,r*.41,palette[Math.floor(n(2,5))],(j-1)*.7)
   }
  }
 }
 function fence(){
  const snow=season===3
  seed=172
  for(let i=0;i<5;i++){
   ctx.beginPath();ctx.moveTo(-272,798+i*19)
   for(let x=-272;x<2305;x+=320)ctx.quadraticCurveTo(x+160,805+i*19,x+320,798+i*19)
   ctx.strokeStyle='#2a2030cd';ctx.lineWidth=i?1.25:2.1;ctx.stroke()
  }
  for(let x=-272;x<2305;x+=320){
   const skew=n(-6,6),y=n(769,785)
   shape([[x-10,902],[x+skew-9,y+4],[x+skew-4,y],[x+skew+9,y+2],[x+9,904]],'#302637')
   line(x+skew+7,y+4,x+7,899,2.5,'#956248')
   if(snow)ellipse(x+skew,y+1,11,3.8,'#f2d9d4')
   for(let i=0;i<12;i++)line(x+n(-8,7),899,x+n(-7,7)+skew,n(y+6,895),1,'#100d1d60')
  }
  for(let x=L;x<R;x+=42)line(x,799,x+1,880,.8,'#241c2859')
 }
 const leaves=[
  ['#19252a','#273832','#455637','#819443','#d4bc68','#f4bcb2'],
  ['#171e27','#1f2c2a','#333e28','#5c6b2c','#ac9a39','#ffe187'],
  ['#231924','#3b2025','#642825','#aa4020','#e66e21','#ffb33b'],
  ['#342537','#443748','#544253','#63505b','#9f8790','#f9d6cd']]
 function shrub(x,y,w,h){
  const p=leaves[season],win=season===3
  for(let k=0;k<46;k++){
   let t=n(-1,1),u=x+t*w,v=y-h*(1-t*t*.48)*n(.56,1.15)
   let b=x+t*w*.25+(win?n(-.37,.37)*w:0)
   if(win){
    const m=(b+u)/2+n(-15,15),e=(y+v)/2
    line(b,y,m,e,n(1,3),p[0]);line(m,e,u,v,n(.9,2),p[0])
   } else line(b,y,u,v,n(1,3),p[0])
   for(let j=0;j<11;j++){
    let f=n(.12,.82),a=b+(u-b)*f,d=y+(v-y)*f,s=a+n(-.31,.31)*w,q=d-n(.1,.32)*h
    line(a,d,s,q,n(.6,1.6),p[0])
    if(win){line(s,q,s+n(-15,20),q-n(4,32),.8,p[1]);continue}
    for(let l=0;l<14;l++){
     const r=n(-24,24),m=n(-16,18),col=rand()*(m<0&&q<y-h*.75?3.3:1.8)
     ellipse(s+r,q+m,n(3,10),n(1.6,5),p[Math.floor(col)],n(-2,2))
    }
   }
  }
 }
 function lawn(){
  const turf=[
   ['#88a650','#5e8143','#38593c','#223835'],
   ['#7b9142','#55763e','#364f38','#243635'],
   ['#a49a51','#797c40','#515a35','#363830']
  ][season]
  fill(L,882,W,430,grad(882,1260,...turf))
  // The stripes fan out towards the viewer from the fence line.
  const near=x=>1200+(x-1200)*2.06
  for(let x=-328;x<R;x+=264){
   shape([[x,882],[x+132,882],[near(x+132),1312],[near(x),1312]],'#1629381a')
  }
  // A narrow strip of shade along the hedge, dappled with light.
  fill(L,882,W,56,grad(882,938,'#1e233579','#27343600'))
  for(let i=0;i<360;i++){
   const x=n(L,R),y=n(886,1260)
   ellipse(x,y,n(16,119),n(.6,3.8),pick(['#ffffb910','#24303a12']),n(-.025,.025))
  }
  for(let i=0;i<22000;i++){
   const x=n(L,R),y=n(886,1270),length=n(1,3.5)*(1+(y-886)/700)
   line(x,y,x+n(-2,2),y-length,n(.6,1.5),pick(['#f1ea9a31','#26373532','#b4ba5836']))
  }
 }
 function yard(){
  seed=232
  // One unbroken foreground on the same plane as the fence, at any zoom.
  if(season===3){
   fill(L,882,W,430,grad(880,1150,'#aba4bf','#ddd2db','#aeadc9'))
   for(let k=0;k<320;k++){
    const x=n(L,R),y=n(881,1180)
    ellipse(x,y,n(25,330),n(3,15),pick(['#fee2e63d','#827fa421']),n(-.045,.015))
   }
  }else lawn()
  for(let x=-272;x<2305;x+=320){
   line(x,890,x-60,906,8,'#201b332e')
  }
  fence()
  for(const bush of [[-18,903,208,230],[315,905,160,156],[515,896,113,120],[970,890,67,57],[1620,900,97,129],[1838,906,150,215],[2113,911,235,295]])shrub(...bush)
 }
 function tree(){
  seed=1249
  const bark='#211b28', p=leaves[season],clusters=[]
  // Trace the fork that bends away from the trunk in the winter photograph.
  const trunk=new Path2D('M-166 1011 Q-26 957 6 893 Q52 700 32 567 L8 375 L-16 330 Q-81 265 -193 246 L-180 192 Q-47 216 1 246 L-26 -165 H127 Q105 35 144 120 Q160 156 211 118 Q295 79 358 -28 L420 -22 Q362 78 265 145 Q201 181 170 242 Q142 362 168 497 Q180 728 189 820 Q205 925 312 976 Q242 960 211 967 L254 1001 Q169 967 135 978 L42 1006Z')
  ctx.fillStyle=bark;ctx.fill(trunk)
  ctx.save();ctx.clip(trunk)
  for(let i=0;i<2400;i++){
   const x=n(-50,242),y=n(-50,961)
   line(x,y,x+n(-4,8),y+n(5,95),n(.7,4),pick(['#45303b55','#0a0e1966','#6940352a']))
  }
  ctx.restore()
  function limb(x,y,a,len,w,depth){
   const start=a
   for(let i=0;i<5;i++){
    const b=a+n(-.12,.12),u=x+cos(b)*len/5,v=y+sin(b)*len/5
    const r=Math.max(.63,w*(1-i*.105)),s=Math.max(.46,r-w*.105)
    const dx=sin(b),dy=-cos(b)
    shape([[x-dx*r,y-dy*r],[x+dx*r,y+dy*r],[u+dx*s,v+dy*s],[u-dx*s,v-dy*s]],bark)
    if(w>2)ellipse(x,y,r,r,bark)
    if(w>5&&b<.32&&i>0)line(x+dx*r,y+dy*r,u+dx*s,v+dy*s,1.7,season===3?'#e7d8d5':'#764337')
    x=u;y=v;a=b+.024
    if(i===2&&depth>0)limb(x,y,start+n(-1.04,-.35),len*n(.46,.71),w*.33,depth-1)
   }
   if(depth>0){
    limb(x,y,a+n(-.36,.25),len*n(.59,.85),w*.56,depth-1)
    limb(x,y,a+n(.41,.95),len*n(.52,.78),w*.39,depth-1)
   }else if(x>L-20&&x<R+20&&y>-200&&y<627)clusters.push([x,y])
  }
  limb(117,205,-.62,258,33,5)
  limb(295,69,.1,299,20,5)
  limb(132,366,-.92,185,14,5)
  limb(201,180,-.13,169,8,4)
  limb(358,-52,.11,355,11,5)
  limb(79,458,-2.35,142,20,4)
  limb(2250,-47,2.72,216,9,4)
  if(season===3)return
  // Group leaves along the ends of the recursive limbs. Keep the lower edges porous.
  for(let [x,y] of clusters){
   if(y>460&&x>280||x>1060&&x<1740||rand()<(season===2?.24:.12))continue
   const radius=n(15,63), tint=rand()*.9+Math.min(1,Math.max(0,y/340))
   for(let j=0;j<66;j++){
    const a=n(0,PI*2),r=radius*sqrt(rand()),u=x+r*cos(a),v=y+.79*r*sin(a)
    const warm=Math.max(0,(u-x+v-y)/radius)
    let k=Math.min(5,Math.floor(tint+warm*1.85+rand()*1.25))
    if(season===0&&rand()<.09)k=5
    ellipse(u,v,n(3,10),n(1.8,5.5),p[k],n(-1.8,1.8))
   }
  }
 }
 const painters=[town,field,yard,tree]
 function make(i,s,options={}){
  corn=options.corn??true;blue=options.blue??true;grazing=options.grazing??(s===0)
  const canvas=document.createElement('canvas');canvas.width=W;canvas.height=H
  ctx=canvas.getContext('2d');ctx.translate(256,144);season=s;ctx.lineCap='round'
  painters[i]();ctx=null;return canvas
 }
 return {make,W,H,layers:painters.length}
})()

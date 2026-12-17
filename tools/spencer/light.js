// Heights are measured relative to sunset so a single lighting score can run
// against four different day lengths. Colors below are display-referred RGB.
const Lighting=(()=>{
 const beats=[
 // minute, zenith, middle sky, lower sky, horizon, cloud shadows, cloud light, illumination, sun height
 [-180,'0c1029','191e40','2a3051','59517a','181b37','353656',.08,-.6],
 [-85,'111535','272b5d','694b76','bf6a75','25204b','7c4a6a',.16,-.28],
 [-44,'211f4b','644477','d7526b','ff814b','3c2e5a','ff5151',.32,-.13],
 [-18,'45385e','a35683','fa6062','ff9a52','61345d','ff5653',.56,-.04],
 [0,'4e4977','cb728d','ff935c','ffcc72','67486e','ff8965',.73,0],
 [32,'494f80','bc7796','ff9969','ffdb88','5e4c77','ff9972',.88,.095],
 [75,'465688','a787a8','fdb887','ffe0a7','635a87','ffaf80',1,.208],
 [132,'395e92','819bbe','f8cbb2','ffe8b1','7279a1','ffcca0',1.09,.355],
 [254,'3167a2','75abcf','c4dce2','fff0cc','8194b0','fff3da',1.22,.6],
 [460,'235894','74afd8','c0dfe9','ffeece','839ab4','fff7e8',1.32,.86]]
 const rgb=s=>s.match(/../g).map(t=>parseInt(t,16)/255)
 const mix=(a,b,t)=>a+(b-a)*t
 function light(minute,rise,set){
  let dawn=minute<(set+rise)/2
  let delta=dawn?minute-rise:set-minute
  let i=1
  while(i<beats.length-1&&delta>beats[i][0])i++
  let a=beats[i-1],b=beats[i],t=Math.max(0,Math.min(1,(delta-a[0])/(b[0]-a[0])))
  let colors=[]
  for(let j=1;j<=6;j++){
   const lo=rgb(a[j]),hi=rgb(b[j]);colors.push(lo.map((v,k)=>mix(v,hi[k],t)))
  }
  const warm=Math.max(0,Math.min(1,1-Math.abs(delta-15)/165))
  const f=(minute-rise)/(set-rise)
  return {colors,delta,warm,dawn,exposure:mix(a[7],b[7],t),height:mix(a[8],b[8],t),sx:.31+.38*f}
 }
 const fragment=`#version 300 es
 precision highp float;
 out vec4 pixel;
 uniform vec2 size,cam,sun;
 uniform vec3 palette[6],sisters[7];
 uniform float time,cloud,wind,warm,brightness,delta,zoom,blend,snow,morning;
 uniform float front,flash,bursts;
 uniform sampler2D skyMap,noiseMap,far1,far2,crop1,crop2,yard1,yard2,wood1,wood2;
 float sat(float x){return clamp(x,0.,1.);}
 float hash(vec2 p){
  vec3 p3=fract(vec3(p.xyx)*vec3(.1031,.1030,.0973));
  p3+=dot(p3,p3.yzx+33.33);return fract((p3.x+p3.y)*p3.z);
 }
 float noise(vec2 p){return texture(noiseMap,(p+.5)/256.).r;}
 float fbm(vec2 p){
  mat2 m=mat2(1.65,-1.25,1.25,1.65);
  float v=.5*noise(p);
  p=m*p+17.3;v+=.25*noise(p);
  p=m*p+7.9;v+=.125*noise(p);
  p=m*p+15.;v+=.065*noise(p);
  p=m*p+4.;v+=.035*noise(p);
  p=m*p+53.;v+=.02*noise(p);return v;
 }
 float clump(vec2 p){
  float a=fbm(p*.57+vec2(10.6,2.4));
  return fbm(p+.78*vec2(a,noise(p+7.)+.6*a))*.73+.27*a;
 }
 vec3 sky(vec2 p,float d,float horizon,float aspect){
  float h=max(.0,horizon-p.y);
  float y=1.-h/horizon;
  vec3 col=mix(palette[0],palette[1],smoothstep(-.24,.69,y));
  col=mix(col,palette[2],smoothstep(.48,.88,y));
  col=mix(col,palette[3],smoothstep(.75,1.03,y));
  col+=vec3(.025,.073,.105)*morning*warm;
  float sunUp=smoothstep(-75.,-3.,delta);
  float hot=sunUp*warm;
  col+=vec3(.26,.09,.021)*exp(-d*3.6)*hot;
  float night=1.-smoothstep(-125.,-30.,delta);
  vec2 star=p*vec2(aspect,1.)*94.;
  vec2 cell=floor(star);
  float key=hash(cell);
  float pt=length(fract(star)-vec2(hash(cell+1.3),hash(cell+4.9)));
  if(key>.94)col+=night*(.87+.26*sin(time*1.1+key*542.))*exp(-pt*14.)*smoothstep(.02,.32,h);
  vec2 moon=(p-vec2(.797,.175))*vec2(aspect,1.);
  float md=length(moon);
  col+=night*(vec3(.15,.18,.25)*exp(-md*18.)+vec3(.9,.89,.73)*(1.-smoothstep(.021,.022,md))*smoothstep(.019,.020,length(moon+vec2(.009,.006))));
  // Receding cloud sheets, with lit lower edges and high wisps.
  float scroll=time*wind*.012;
  float x=(p.x-.5)*aspect;
  float band=h+.042*x+.023*sin(x*3.+.6);
  vec2 q=vec2(x*2.75,band*8.)+vec2(13.-scroll,31.);
  float wisps=fbm(q*vec2(.71,2.45)+1.65*fbm(q*.75));
  col=mix(col,palette[5],smoothstep(.37,.78,wisps)*cloud*.5);
  float z=max(h+.055,.035);
  vec2 uv=vec2(1.8*x/(.52+z),-3.9*log(z)+x*.45)+vec2(48.-scroll,10.);
  float v=clump(uv);
  float tiny=fbm(uv*vec2(2.8,5.1)+22.);
  v+=.135*(tiny-.5);
  float cut=.745-.41*cloud+.08*sin(x*3.+h*5.)+.065*exp(-d*6.);
  float cover=smoothstep(cut-.058,cut+.057,v)*smoothstep(.0,.095,h)*smoothstep(.0,.2,cloud);
  float shade=smoothstep(cut-.015,cut+.185,v+.18*(tiny-.5)+.16*(h-.27));
  vec3 lit=palette[5]+vec3(.23,.19,.073)*hot*exp(-d*3.)+vec3(.08,.045,.03)*(tiny-.5);
  vec3 dark=mix(palette[4],palette[2],.72*pow(sat(1.-h*2.2),2.));
  vec3 cloudColor=mix(lit,dark,shade);
  col=mix(col,cloudColor,cover*.89);
  float fine=fbm(vec2(x*5.1-scroll*.67,band*69.)+vec2(154.,42.)+fbm(q)*.96);
  col=mix(col,lit,smoothstep(.54,.78,fine)*cloud*smoothstep(.0,.22,h)*.59);
  // Bands of backlit cloud just after sundown.
  float ember=smoothstep(-62.,-27.,delta)*(1.-smoothstep(-15.,9.,delta))*(1.-morning);
  if(ember>0.){
   vec2 st=vec2(x*2.9-scroll,band*114.+1.1*fbm(q));
   float stripe=fbm(st);
   float mask=ember*cloud*smoothstep(.0,.08,h)*(1.-smoothstep(.31,.51,h));
   col=mix(col,vec3(.34,.18,.36),mask*smoothstep(.36,.68,stripe));
   col+=vec3(.62,.05,.012)*mask*smoothstep(.38,.54,1.-stripe);
  }
  float veil=1.-cover*.69;
  col+=hot*vec3(.57,.29,.08)*exp(-d*7.9)*veil;
  col+=sunUp*vec3(.69,.47,.27)*exp(-d*25.)*veil;
  col=mix(col,vec3(1.,1.,.94),sunUp*(1.-smoothstep(.032,.0333,d))*(1.-.78*cover*shade));
  // A faint group of seven stellar cores, behind all four planes.
  if(sisters[0].z>0.){
   vec2 scale=vec2(aspect,1.);
   float proximity=length((p-sisters[0].xy)*scale);
   if(proximity<.19){
    float transmission=(1.-.89*cover)*(1.-.28*cloud);
    vec3 glow=vec3(0.);
    for(int i=0;i<7;i++){
     float power=sisters[i].z;
     float radius=length((p-sisters[i].xy)*scale);
     radius/=max(.45,min(1.,aspect*1.22));
     float core=radius/(.00094+.00108*power);
     float pulse=.94+.06*sin(time*1.67+float(i)*1.75);
     glow+=power*pulse*(vec3(.86,.92,1.)*exp(-core*core)
          +vec3(.115,.16,.22)*exp(-radius*355.)
          +vec3(.009,.018,.032)*exp(-radius*145.));
    }
    col+=glow*transmission;
   }
  }
  return col;
 }
 vec2 texcoord(vec2 p,float scale,float depth,float anchor){
  float aspect=size.x/size.y;
  float span=min(2190.,aspect*1152.);
  float w=mix(span,max(span,1400.),scale);
  // A portrait screen needs extra sky, without repeating the edge of the canopy.
  if(depth==1.)w=max(w,mix(1810.,1400.,smoothstep(.55,1.42,aspect)));
  float x=(p.x-.5)*w+1024.+cam.x*depth+anchor*(2048.-w);
  float vh=w/aspect;
  if(depth>.5)vh=min(vh,1220.);
  float y=(p.y-.604)*vh+696.+cam.y*depth;
  return vec2(x+256.,y+144.)/vec2(2560.,1440.);
 }
 vec4 over(vec4 a,vec4 b){return b+a*(1.-b.a);}
 void main(){
  vec2 screen=vec2(gl_FragCoord.x/size.x,1.-gl_FragCoord.y/size.y);
  vec2 p=(screen-vec2(.5,.604))/zoom+vec2(.5,.604);
  float aspect=size.x/size.y;
  float portrait=1.-smoothstep(.55,1.5,aspect);
  float hzn=.604;
  vec2 s=sun;
  s.y+=portrait*(.604-s.y)*.27;
  s.x+=cam.x*-.00005;
  float d=length((p-s)*vec2(aspect,1.));
  vec3 skyCol=vec3(0.);
  if(p.y<.66)skyCol=sky(p,d,hzn,aspect);
  // Composite atmospheric effects before the town, field, yard and tree.
  if((front+bursts)>0.&&screen.y<.66){
   vec4 bank=texture(skyMap,screen/vec2(1.,.66));
   skyCol=skyCol*(1.-front*bank.a)+bank.rgb*(front+bursts);
  }
  vec2 f=texcoord(p,.39,.11,.012);
  vec2 c=texcoord(p,.18,.28,0.);
  vec2 y=texcoord(p,.8,.62,0.);
  vec2 b=texcoord(p,1.,1.,-.49);
  b.y+=portrait*.079*smoothstep(.04,.29,b.y)*(1.-smoothstep(.29,.69,b.y));
  b.y+=.049*smoothstep(.06,.34,b.y)*(1.-smoothstep(.34,.7,b.y));
  float breeze=wind*(sin(time*1.41+5.*p.x)+.44*sin(time*2.3+11.*p.x));
  b.x+=.0024*breeze*smoothstep(.12,.43,b.x);
  c.x+=breeze*.0018*sin(p.x*57.+time*.91);
  vec4 town=mix(texture(far1,f),texture(far2,f),blend);
  vec4 corn=mix(texture(crop1,c),texture(crop2,c),blend);
  vec4 yard=mix(texture(yard1,y),texture(yard2,y),blend);
  vec4 wood=mix(texture(wood1,b),texture(wood2,b),blend);
  float sunUp=smoothstep(-58.,-2.,delta);
  float r=abs(p.x-s.x)*aspect;
  float glow=warm*sunUp*(1.-front);
  vec3 tint=mix(vec3(.26,.34,.66),vec3(1.),smoothstep(.0,.85,brightness));
  tint*=mix(vec3(1.),vec3(.8,1.05,1.),morning*warm);
  vec3 light=tint*brightness;
  float moonlight=1.-smoothstep(-160.,-34.,delta);
  light+=moonlight*vec3(.103,.159,.264);
  vec3 frost=moonlight*snow*vec3(.125,.169,.215);
  vec3 haze=palette[2]*.42+vec3(.14,.074,.072);
  town.rgb=mix(town.rgb*light,haze*town.a,.17+snow*.17);
  town.rgb+=vec3(.65,.31,.08)*glow*exp(-r*4.2)*town.a;
  // Small amber windows on the far bank at blue hour.
  vec2 bulbs=vec2(f.x*290.,f.y*317.);
  float key=hash(floor(bulbs));
  if(key>.85&&f.y>.577&&f.y<.591)town.rgb+=vec3(1.,.72,.32)*exp(-length(fract(bulbs)-.5)*9.)*(1.-smoothstep(-50.,16.,delta))*town.a;
  float glint=noise(vec2(c.x*12.,c.y*430.));
  corn.rgb*=light+frost;
  corn.rgb+=glow*corn.a*vec3(.99,.55,.14)*exp(-r*7.)*(.25+.6*glint);
  yard.rgb*=light+frost;
  // Low light spills through the wire fence onto the grass.
  float lawnY=y.y*1440.-144.-882.;
  yard.rgb+=vec3(.27,.143,.035)*glow*(1.-snow)*yard.a*exp(-r*3.8)
    *smoothstep(-1.,22.,lawnY)*exp(-max(lawnY,0.)*.005);
  wood.rgb*=light;
  vec4 scene=over(over(over(town,corn),yard),wood);
  scene.rgb*=mix(vec3(1.),vec3(.27,.39,.54),front);
  scene.rgb+=flash*(scene.rgb*1.5+scene.a*vec3(.059,.075,.124));
  vec3 color=scene.rgb+skyCol*(1.-scene.a);
  color+=glow*vec3(1.,.49,.13)*exp(-d*8.8)*(.24+.35*scene.a);
  color+=vec3(.022,.019,.043);
  color*=1.-.27*dot(screen-.5,screen-.5);
  color+=(hash(gl_FragCoord.xy)-.5)*.043;
  pixel=vec4(color,1.);
 }`
 function engine(view){
  const gl=view.getContext('webgl2',{alpha:false,antialias:false,preserveDrawingBuffer:false})
  if(!gl)return flat(view)
  const program=gl.createProgram()
  function compile(type,src){
   const s=gl.createShader(type);gl.shaderSource(s,src);gl.compileShader(s)
   if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(s))
   gl.attachShader(program,s)
  }
  compile(gl.VERTEX_SHADER,`#version 300 es
  void main(){gl_Position=vec4(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.,0.,1.);}`)
  compile(gl.FRAGMENT_SHADER,fragment)
  gl.linkProgram(program)
  if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program))
  gl.useProgram(program)
  const loc={},u=k=>loc[k]??(loc[k]=gl.getUniformLocation(program,k))
  const map=gl.createTexture()
  gl.bindTexture(gl.TEXTURE_2D,map)
  let r=354
  const data=Uint8Array.from({length:65536},()=>((r=Math.imul(r,1664525)+1013904223>>>0)>>>24))
  gl.texImage2D(gl.TEXTURE_2D,0,gl.R8,256,256,0,gl.RED,gl.UNSIGNED_BYTE,data)
  gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR)
  gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,true)
  const weather=gl.createTexture()
  gl.activeTexture(gl.TEXTURE0+9);gl.bindTexture(gl.TEXTURE_2D,weather)
  gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,1,1,0,gl.RGBA,gl.UNSIGNED_BYTE,null)
  gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR)
  gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE)
  gl.uniform1i(u('skyMap'),9)
  let cache=new Map()
  function build(scene){
   if(cache.has(scene))return cache.get(scene)
   const textures=[]
   gl.activeTexture(gl.TEXTURE1)
   for(let i=0;i<World.layers;i++){
    const surface=World.make(i,scene.season,scene),tex=gl.createTexture()
    gl.bindTexture(gl.TEXTURE_2D,tex)
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,surface)
    gl.generateMipmap(gl.TEXTURE_2D)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR)
    for(let axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE)
    surface.width=1;textures.push(tex)
   }
   cache.set(scene,textures);return textures
  }
  const names=['far','crop','yard','wood']
  function draw(a,l){
   for(let [s,items] of cache)if(s!==a.previous&&s!==a.scene){
    items.forEach(t=>gl.deleteTexture(t));cache.delete(s)
   }
   ;[a.previous,a.scene].map(build).forEach((items,j)=>items.forEach((tex,i)=>{
    const unit=i*2+j+1
    gl.activeTexture(gl.TEXTURE0+unit);gl.bindTexture(gl.TEXTURE_2D,tex)
    gl.uniform1i(u(names[i]+(j+1)),unit)
   }))
   gl.viewport(0,0,view.width,view.height)
   gl.uniform2f(u('size'),view.width,view.height)
   gl.uniform2f(u('cam'),a.x,a.y)
   gl.uniform2f(u('sun'),l.sx,.604-l.height)
   gl.uniform3fv(u('palette[0]'),l.colors.flat())
   gl.uniform3fv(u('sisters[0]'),l.sisters)
   const skyLayer=l.bank||l.bursts
   if(skyLayer){
    gl.activeTexture(gl.TEXTURE0+9)
    gl.bindTexture(gl.TEXTURE_2D,weather)
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,skyLayer)
   }
   const uniforms={bursts:+!!l.bursts,front:l.cover,flash:l.flash,time:a.elapsed,wind:a.wind+l.gust*3.2,cloud:a.cloud,zoom:a.zoom,blend:a.blend,snow:a.snow,warm:l.warm,delta:l.delta,brightness:l.exposure,morning:+l.dawn}
   for(let k in uniforms)gl.uniform1f(u(k),uniforms[k])
   gl.drawArrays(gl.TRIANGLES,0,3)
  }
  return draw
 }
 // A simpler paint path keeps time, season and parallax available without WebGL.
 function flat(view){
  let cache=[],s=-1
  const c=view.getContext('2d')
  return (a,l)=>{
   if(s!==a.scene){s=a.scene;cache=Array.from({length:World.layers},(_,i)=>World.make(i,s.season,s))}
   const w=view.width,h=view.height,k=Math.max(w/2100,h/1152)*a.zoom
   const gradient=c.createLinearGradient(0,0,0,h*.62)
   l.colors.slice(0,4).forEach((rgb,i)=>gradient.addColorStop([0,.5,.84,1][i],'rgb('+rgb.map(v=>v*255).join(',')+')'))
   c.fillStyle=gradient;c.fillRect(0,0,w,h)
   const sx=w*(.5+(l.sx-.5)*a.zoom),sy=h*(.604-l.height*a.zoom)
   if(l.delta>-54){
    const glow=c.createRadialGradient(sx,sy,0,sx,sy,h*.32)
    glow.addColorStop(0,'#fff8bdd9');glow.addColorStop(1,'#ff9d3c00')
    c.fillStyle=glow;c.fillRect(0,0,w,h)
    c.beginPath();c.arc(sx,sy,.032*h*a.zoom,0,Math.PI*2);c.fillStyle='#fff5be';c.fill()
   }
   c.fillStyle='rgba(232,183,186,'+a.cloud*.13+')'
   for(let i=0;i<80;i++){
    let x=w*((i*.618+a.elapsed*.002*a.wind)%1.5-.25),y=h*(.285+.24*Math.sin(i*51))
    c.beginPath();c.ellipse(x,y,w*(.1+.07*Math.sin(i)),h*.009,-.04,0,6.29);c.fill()
   }
   if(l.sisters[2]){
    c.save();c.globalCompositeOperation='lighter'
    for(let i=0;i<21;i+=3){
     const x=w*(.5+(l.sisters[i]-.5)*a.zoom),y=h*(.604+(l.sisters[i+1]-.604)*a.zoom)
     const size=Math.min(h,w*1.22)*.00147*a.zoom
     c.globalAlpha=l.sisters[i+2]*(1-.65*a.cloud)
     const glow=c.createRadialGradient(x,y,0,x,y,12*size)
     glow.addColorStop(0,'#e4f4ff38');glow.addColorStop(.13,'#7cb7ff13');glow.addColorStop(1,'#416bce00')
     c.fillStyle=glow;c.fillRect(x-12*size,y-12*size,24*size,24*size)
     c.fillStyle='#ffffff';c.beginPath();c.arc(x,y,size,0,Math.PI*2);c.fill()
    }
    c.restore()
   }
   if(l.bank||l.bursts){
    c.save()
    if(l.bursts)c.globalCompositeOperation='lighter'
    else c.globalAlpha=l.cover
    c.drawImage(l.bank||l.bursts,0,0,w,h*.66);c.restore()
   }
   c.filter='brightness('+(Math.max(.34,l.exposure)*(1-.63*l.cover)+l.flash*.69)+')'
   cache.forEach((t,i)=>{
    const d=[.11,.28,.62,1][i]
    const kx=i===3?Math.min(k,w/1420*a.zoom):i===0?Math.min(k,w/870*a.zoom):k
    const ky=i===0?kx:k
    c.drawImage(t,(i===3?0:w/2)-(i===3?256:1280)*kx-a.x*d*kx,h*.604-(840+a.y*d)*ky,World.W*kx,World.H*ky)
   })
   c.filter='none'
  }
 }
 return {light,engine,flat,mix}
})()

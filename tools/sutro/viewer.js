import * as T from 'three';
import { GLTFLoader } from './vendor/loaders/GLTFLoader.js';
import { OrbitControls } from './vendor/controls/OrbitControls.js';
import { atmosphere, sky } from './atmosphere.js';

const icons = {
  sun:'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5 M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0',
  fog:'M3 6h13M7 10h14M3 14h15M8 18h13',
  sunset:'M2 17h20M6 21h12M6 17a6 6 0 0 1 12 0M12 3v5M4 8l2 2m14-2-2 2',
  plus:'M5 12h14M12 5v14', minus:'M5 12h14',
  rotate:'M5 7C-3 12 5 18 15 16l-3-3m3 3-3 3M19 17C27 12 19 6 9 8l3 3M9 8l3-3',
  reset:'M4 10a8 8 0 1 1 1 7M4 4v6h6', full:'M4 9V4h5m6 0h5v5m0 6v5h-5M9 20H4v-5'
};
const $ = s=>document.querySelector(s);
const canvas=$('canvas'), status=$('#status');
for(const btn of document.querySelectorAll('[data-icon]')){
  btn.title ||= btn.textContent;
  btn.setAttribute('aria-label',btn.title);
  btn.insertAdjacentHTML('afterbegin',`<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${icons[btn.dataset.icon]}"/></svg>`);
}
if(matchMedia('(pointer:coarse)').matches) $('#help').textContent='Drag to orbit · Pinch to zoom · Double-tap to focus';
const V=T.Vector3, color=h=>new T.Color(h);
const views=[...document.querySelectorAll('nav button')], modes=[...document.querySelectorAll('#weather button')];
function select(group,index){group.forEach((el,i)=>el.setAttribute('aria-pressed',i===index));}
async function start(){
  const renderer=new T.WebGLRenderer({canvas,antialias:true,alpha:false});
  renderer.toneMapping=T.ACESFilmicToneMapping;
  renderer.shadowMap.enabled=true;
  renderer.shadowMap.type=T.PCFSoftShadowMap;
  renderer.shadowMap.autoUpdate=false;
  const scene=new T.Scene(), camera=new T.PerspectiveCamera(32,1,.1,6000);
  const controls=new OrbitControls(camera,canvas);
  controls.enableDamping=true;
  controls.dampingFactor=.11;
  controls.minDistance=2;
  controls.maxDistance=1150;
  controls.maxPolarAngle=Math.PI*.94;
  controls.autoRotateSpeed=.55;
  controls.zoomToCursor=true;
  controls.cursor.set(0,149,0);
  controls.maxTargetRadius=180;
  const hemi=new T.HemisphereLight(0xd1e4ff,0xcead91,1.7);
  const key=new T.DirectionalLight(0xffe1c0,3.5);
  key.target.position.y=146;
  key.castShadow=true;
  key.shadow.mapSize.setScalar(Math.min(innerWidth<700?2048:4096,renderer.capabilities.maxTextureSize));
  Object.assign(key.shadow.camera,{left:-85,right:85,top:175,bottom:-175,near:100,far:700});
  key.shadow.camera.updateProjectionMatrix();
  key.shadow.normalBias=.075;
  key.shadow.bias=-.000035;
  scene.add(key,key.target,hemi);
  T.MathUtils.seededRandom(977);
  const noise=new T.DataTexture(Uint8Array.from({length:65536},()=>T.MathUtils.seededRandom()*256),256,256,T.RedFormat);
  noise.magFilter=noise.minFilter=T.LinearFilter;
  noise.wrapS=noise.wrapT=T.RepeatWrapping;
  noise.needsUpdate=true;
  const env={randomMap:{value:noise},marine:{value:1},dusk:{value:0},sunlight:{value:new V()}};
  // Render the distant layer separately so high DPI displays retain crisp steelwork.
  const backdrop=new T.Scene();
  const dome=new T.Mesh(new T.SphereGeometry(3000,48,24),new T.ShaderMaterial({
    side:T.BackSide,depthWrite:false,uniforms:env,fragmentShader:sky,
    vertexShader:'varying vec3 ray; void main(){ray=position;gl_Position=projectionMatrix*viewMatrix*vec4(position+cameraPosition,1.);}'
  }));
  dome.frustumCulled=false;
  backdrop.add(dome);
  const skyBuffer=new T.WebGLRenderTarget(1,1,{depthBuffer:false,type:renderer.extensions.has('EXT_color_buffer_float')?T.HalfFloatType:T.UnsignedByteType});
  scene.background=skyBuffer.texture;
  let dirty=true,flight=null;
  function resize(){
    camera.aspect=innerWidth/innerHeight;
    camera.fov=camera.aspect<.72?40:32;
    camera.updateProjectionMatrix();
    renderer.setPixelRatio(Math.min(2,Math.max(1.5,devicePixelRatio),2400/Math.max(innerWidth,innerHeight)));
    renderer.setSize(innerWidth,innerHeight,false);
    const scale=Math.min(1,960/Math.max(innerWidth,innerHeight));
    skyBuffer.setSize(Math.ceil(innerWidth*scale),Math.ceil(innerHeight*scale));
    dirty=true;
  }
  addEventListener('resize',resize);resize();
  const response=await fetch($('#model')?.textContent || './sutro.glb.gz');
  if(!response.ok)throw Error('Tower model unavailable');
  const bytes=await response.arrayBuffer();
  const data=new Uint8Array(bytes)[0]===31?await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer():bytes;
  const model=(await new GLTFLoader().parseAsync(data,'')).scene;
  const tower=model.children.slice(0,6);
  model.children.forEach((group,i)=>group.traverse(o=>{
    if(!o.isMesh)return;
    o.castShadow=i<7;
    o.receiveShadow=true;
    const m=o.material;
    if(i===8){
      // Break up the repeating canopy silhouettes with small foliage clusters.
      m.defines={...m.defines, CANOPY:1};
    }
    if(m.name.startsWith('ff33'))m.emissive.setRGB(5,.06,.01);
    m.onBeforeCompile=shader=>{
      Object.assign(shader.uniforms,env);
      shader.vertexShader='varying vec3 worldP;\n'+shader.vertexShader.replace('#include <project_vertex>','#include <project_vertex>\nworldP=(modelMatrix*vec4(transformed,1.)).xyz;');
      shader.fragmentShader='varying vec3 worldP;\n'+atmosphere+"\n"+shader.fragmentShader.replace('#include <opaque_fragment>',`
        vec3 delta=worldP-cameraPosition;
        float distanceM=length(delta);
        float haze=1.-exp(-distanceM*.000046-max(0.,distanceM-720.)*.005);
        outgoingLight*=.82+.32*noiseAt(worldP.xz*3.+worldP.y*.46);
        #ifdef CANOPY
        vec2 leafUV=worldP.xz+worldP.y*vec2(.37,.82);
        float edges=noiseAt(leafUV*3.)*.65+noiseAt(leafUV*9.)*.35;
        if(edges<.28)discard;
        outgoingLight*=.1+edges*edges*2.35;
        #endif
        outgoingLight=sea(mix(outgoingLight,groundHaze(normalize(delta)),haze),normalize(delta),distanceM);
        #include <opaque_fragment>`);
    };
  }));
  scene.add(model);
  function weather(i){
    select(modes,i);
    env.marine.value=i===1?1:0;
    env.dusk.value=i===2?1:0;
    const sun=env.sunlight.value;
    sun.set(...[[-.83,.42,.54],[-.87,.28,.4],[-.44,.086,-.9]][i]).normalize();
    key.position.copy(key.target.position).addScaledVector(sun,400);
    key.color.copy(color([0xffeed6,0xffd6a3,0xff9550][i]));
    key.intensity=[3.55,4.15,4.6][i];
    hemi.intensity=[1.85,1.68,.83][i];
    renderer.shadowMap.needsUpdate=dirty=true;
  }
  modes.forEach((el,i)=>el.onclick=()=>weather(i));weather(1);
  const presets=[[157,585,.44,.044],[166,124,.82,-.26],[231,110,.47,-.15],[263,168,.37,.19]];
  function auto(on){
    controls.autoRotate=on;
    $('[data-icon=rotate]').setAttribute('aria-pressed',on);
    dirty=true;
  }
  function fly(target,offset,immediate=false){
    auto(false);
    if(immediate){
      controls.target.copy(target);camera.position.copy(target).add(offset);controls.update();return;
    }
    const begin=new T.Spherical().setFromVector3(camera.position.clone().sub(controls.target));
    const end=new T.Spherical().setFromVector3(offset);
    end.theta=begin.theta+Math.atan2(Math.sin(end.theta-begin.theta),Math.cos(end.theta-begin.theta));
    flight={start:performance.now(),from:controls.target.clone(),target,begin,end};
  }
  function preset(i,now=false){
    select(views,i);
    const [y,r,az,el]=presets[i];
    fly(new V(0,y,0),new V().setFromSphericalCoords(r*(i===0?(camera.aspect<.72?.86:1):Math.max(1,.65/camera.aspect)),Math.PI/2-el,az),now);
  }
  views.forEach((el,i)=>el.onclick=()=>preset(i));
  preset(0,true);
  function zoom(factor){
    const ray=camera.position.clone().sub(controls.target);
    fly(controls.target.clone(),ray.multiplyScalar(factor).clampLength(2,1150));
  }
  const actions={plus:()=>zoom(.62),minus:()=>zoom(1.6),reset:()=>preset(0),rotate:()=>{flight=null;auto(!controls.autoRotate)},
    full:()=>document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen()};
  for(const [id,fn] of Object.entries(actions))$(`[data-icon=${id}]`).onclick=fn;
  if(!document.fullscreenEnabled)$('[data-icon=full]').remove();
  addEventListener('keydown',e=>{
    if(e.altKey||e.ctrlKey||e.metaKey||e.target.tagName==='BUTTON'&&e.key===' ')return;
    const action={'+':'plus','=':'plus','-':'minus',' ':'rotate',r:'reset',f:'full'}[e.key];
    if(action){e.preventDefault();$(`[data-icon=${action}]`)?.click();}
    if(/^[1-4]$/.test(e.key))preset(Number(e.key)-1);
  });
  const picker=new T.Raycaster();
  function focus(e){
    picker.setFromCamera({x:e.clientX/innerWidth*2-1,y:1-e.clientY/innerHeight*2},camera);
    const hit=picker.intersectObjects(tower,true)[0];
    const point=hit?.point || picker.ray.at(camera.position.distanceTo(controls.target),new V());
    if(Math.hypot(point.x,point.z)>65||point.y>310||point.y<0)return;
    const delta=camera.position.clone().sub(point);
    select(views,-1);
    fly(point,delta.setLength(Math.max(3,delta.length()*.33)));
  }
  canvas.ondblclick=e=>{if(e.pointerType!=='touch' && !e.sourceCapabilities?.firesTouchEvents) focus(e);};
  let tap,down;
  canvas.addEventListener('pointerdown',e=>{down=e.isPrimary?e:null;});
  canvas.addEventListener('pointerup',e=>{
    if(e.pointerType!=='touch'||!down||Math.hypot(e.clientX-down.clientX,e.clientY-down.clientY)>8)return;
    if(tap&&e.timeStamp-tap.timeStamp<330&&Math.hypot(e.clientX-tap.clientX,e.clientY-tap.clientY)<25){focus(e);tap=null;}
    else tap=e;
  });
  controls.addEventListener('start',()=>{flight=null;auto(false);select(views,-1);});
  controls.addEventListener('change',()=>{dirty=true;});
  let last=performance.now();
  function draw(t){
    const dt=Math.min(.1,(t-last)/1000);last=t;
    if(flight){
      const {from,target,start,begin,end}=flight;
      const u=Math.min(1,Math.max(0,(t-start)/(matchMedia('(prefers-reduced-motion: reduce)').matches?1:680)));
      const s=u*u*(3-2*u),lerp=k=>T.MathUtils.lerp(begin[k],end[k],s);
      controls.target.lerpVectors(from,target,s);
      camera.position.setFromSphericalCoords(lerp('radius'),lerp('phi'),lerp('theta')).add(controls.target);
      if(u===1)flight=null;
    }
    // Keep the orbit above the terrain when approaching the tower from below.
    if(camera.position.y<5.99){camera.position.y=6;dirty=true;}
    controls.update(dt);
    if(dirty){
      renderer.setRenderTarget(skyBuffer);renderer.render(backdrop,camera);
      renderer.setRenderTarget(null);renderer.render(scene,camera);dirty=false;
    }
    requestAnimationFrame(draw);
  }
  draw(last);status.remove();
}
start().catch(err=>{console.error(err);status.textContent='Could not load Sutro Tower. Check WebGL 2 and the local server.';});

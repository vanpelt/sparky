// World units are meters. Both sky and mesh rays stop at their first surface.
export const atmosphere = `
uniform sampler2D randomMap;
uniform vec3 sunlight;
uniform float marine, dusk;
float noiseAt(vec2 p){
  vec2 i=floor(p), f=fract(p);
  f=f*f*(3.-2.*f);
  return texture2D(randomMap,(i+f+.5)/256.).r;
}
float turbulence(vec2 uv){
  mat2 turn=mat2(1.65,1.23,-1.23,1.65);
  float f=0.,a=.52;
  for(int i=0;i<5;i++){
    f+=a*noiseAt(uv);
    uv=turn*uv+13.;
    a*=.49;
  }
  return f;
}
vec3 horizon(){return mix(vec3(.98,.85,.74),vec3(1.,.53,.22),dusk);}
vec3 groundHaze(vec3 d){
  vec3 farHills=mix(vec3(.14,.22,.28),vec3(.19,.11,.115),dusk);
  return mix(horizon(),farHills,smoothstep(.012,.3,-d.y));
}
vec3 sea(vec3 rgb,vec3 dir,float dist){
  if(marine<.01)return rgb;
  float slope=abs(dir.y)<.0001?.0001:dir.y;
  float a=(114.-cameraPosition.y)/slope;
  float b=(18.-cameraPosition.y)/slope;
  float start=max(0.,min(a,b));
  float end=min(min(2600.,dist),max(a,b));
  if(end<=start)return rgb;
  float stepSize=min((end-start)/24.,32.);
  float jitter=fract(52.982*fract(dot(gl_FragCoord.xy,vec2(.06711,.00584))));
  float transmission=1.;
  vec3 light=vec3(0.);
  for(int i=0;i<24;i++){
    vec3 p=cameraPosition+dir*(start+(float(i)+.18+.64*jitter)*stepSize);
    vec2 uv=p.xz*.013;
    float height=38.+68.*turbulence(uv);
    float density=smoothstep(-6.,23.,height-p.y);
    float absorb=1.-exp(-density*stepSize*.078);
    float shade=smoothstep(-14.,18.,p.y-height+12.+16.*(noiseAt(uv*2.+sunlight.xz*.27)-.5));
    vec3 c=mix(vec3(.19,.244,.345),vec3(1.22,1.06,.92),shade);
    light+=transmission*absorb*mix(c,horizon(),smoothstep(250.,1900.,length(p-cameraPosition)));
    transmission*=1.-absorb;
    if(transmission<.013)break;
  }
  return mix(rgb,light+transmission*rgb,marine);
}`;
export const sky = atmosphere + `
varying vec3 ray;
void main(){
  vec3 d=normalize(ray);
  float h=max(0.,d.y);
  float sun=max(0.,dot(sunlight,d));
  vec3 zenith=mix(vec3(.032,.139,.32),vec3(.105,.092,.21),dusk);
  vec3 mid=mix(vec3(.20,.418,.715),vec3(.79,.29,.16),dusk);
  vec3 c=mix(horizon(),mid,smoothstep(-.03,.17,h));
  c=mix(c,zenith,1.-exp(-3.7*h));
  vec2 uv=d.xz/(h+.095);
  float wisps=smoothstep(.405,.8,turbulence(uv*vec2(.87,1.4)));
  c=mix(c,mix(vec3(1.25,1.22,1.18),vec3(1.3,.55,.25),dusk),wisps*.42*smoothstep(.005,.12,h));
  c+=vec3(1.,.65,.33)*(pow(sun,12.)*.38+pow(sun,450.)*.8+smoothstep(.999977,.999992,sun)*11.);
  c=mix(c,groundHaze(d),smoothstep(.0,.05,-d.y));
  gl_FragColor=vec4(sea(c,d,5000.),1.);
  #include <tonemapping_fragment>
  #include <colorspace_fragment>
  gl_FragColor.rgb+=(fract(52.982*fract(dot(gl_FragCoord.xy,vec2(.06711,.00584))))-.5)/240.;
}`;

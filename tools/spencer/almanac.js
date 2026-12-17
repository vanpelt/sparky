// UTC dates are calendar labels. The playhead separately stores Spencer wall
// minutes, so changing the viewer's timezone cannot change the date.
const Almanac=(()=>{
 const storeKey='spencer.sky.v2'
 const rates=[.125,.25,.5,1,2,4,8,16]
 const modes=['day','week','month']
 const defaults={day:1,week:8,month:2,year:1}
 const caps={day:16,week:8,month:4,year:4}
 const secondsPerCycle=24
 const display=new Intl.DateTimeFormat('en-US',{month:'short',day:'numeric',year:'numeric',timeZone:'UTC'})
 const local=new Intl.DateTimeFormat('en-US',{timeZone:'America/Chicago',year:'numeric',month:'numeric',day:'numeric',hour:'numeric',minute:'numeric',second:'numeric',hourCycle:'h23'})
 const iso=date=>date.toISOString().slice(0,10)
 const monthName=new Intl.DateTimeFormat('en-US',{month:'long',year:'numeric',timeZone:'UTC'})
 const plusDays=(date,n)=>new Date(+date+n*86400000)
 function label(date,mode){
  if(mode==='month')return monthName.format(date)
  if(mode==='week'){
   const end=plusDays(date,6)
   if(display.formatRange)return display.formatRange(date,end)
   return display.format(date)+' – '+display.format(end)
  }
  return display.format(date)
 }
 function nextDate(date,mode,anchor){
  if(mode!=='month')return plusDays(date,mode==='week'?7:1)
  // Keep a Jan 31 start anchored to the 31st through short months.
  const next=new Date(Date.UTC(date.getUTCFullYear(),date.getUTCMonth()+2,0))
  next.setUTCDate(min(anchor,next.getUTCDate()))
  return next
 }
 function includesFourth(date,mode){
  if(mode==='month')return date.getUTCMonth()===6
  if(mode==='week'){
   const holiday=Date.UTC(date.getUTCFullYear(),6,4)
   return +date<=holiday&&holiday<+plusDays(date,7)
  }
  return stopFor(date)===2
 }
 function now(instant=new Date()){
  const p=Object.fromEntries(local.formatToParts(instant).map(({type,value})=>[type,+value]))
  return {date:new Date(Date.UTC(p.year,p.month-1,p.day)),minute:p.hour*60+p.minute+p.second/60}
 }
 // J2000 right ascension in hours, declination in degrees, visual magnitude.
 // Alcyone, Atlas, Electra, Maia, Merope, Taygeta, Pleione.
 const members=[
  [3.79142,24.105,2.87],[3.81936,24.053,3.63],[3.74792,24.113,3.70],
  [3.76378,24.368,3.87],[3.77211,23.948,4.18],[3.75347,24.467,4.30],
  [3.81978,24.137,5.09]
 ]
 const rad=Math.PI/180,lat=43.14*rad
 const {sin,cos,atan2,asin,tan,min,max}=Math
 const empty=new Float32Array(21)
 const smooth=t=>{t=max(0,min(1,t));return t*t*(3-2*t)}
 let cachedHour,offset
 function daysSinceJ2000(date,minute){
  // The calendar is a Central wall clock, including daylight saving time.
  const hour=+date+Math.floor(minute/60)*3600000
  if(hour!==cachedHour){
   const guess=hour+6*3600000,wall=now(new Date(guess))
   offset=guess-(+wall.date+wall.minute*60000);cachedHour=hour
  }
  return (+date+minute*60000+offset-Date.UTC(2000,0,1,12))/86400000
 }
 // USNO local hour angle, with west longitude negative. In a camera
 // looking due west, north is screen right and west is forward depth.
 function horizontal(lst,ra,dec){
  const ha=lst-ra
  const west=cos(dec)*sin(ha)
  const north=cos(lat)*sin(dec)-sin(lat)*cos(dec)*cos(ha)
  const up=sin(lat)*sin(dec)+cos(lat)*cos(dec)*cos(ha)
  return {west,north,up,alt:asin(up)/rad,az:(atan2(-west,north)/rad+360)%360}
 }
 function nightSky(date,minute){
  const d=daysSinceJ2000(date,minute),years=d/365.25
  const lst=((18.697375+24.065709824279*d)%24*15-95.15)*rad
  // Use the actual solar altitude for twilight even though the painted
  // sun follows a representative seasonal day. USNO, Approximate Solar Coordinates.
  const g=(357.529+.98560028*d)*rad
  const L=(280.459+.98564736*d+1.915*sin(g)+.020*sin(2*g))*rad
  const e=(23.439-.00000036*d)*rad
  const sun=horizontal(lst,atan2(cos(e)*sin(L),cos(L)),asin(sin(e)*sin(L)))
  const stars=members.map(([hours,degrees])=>{
   // First-order precession of the J2000 positions for contemporary dates.
   const a=hours*15*rad,b=degrees*rad
   return horizontal(lst,a+years*(3.075+1.336*sin(a)*tan(b))*15*rad/3600,
    b+years*20.04*cos(a)*rad/3600)
  })
  return {sun,stars}
 }
 function sisters(date,minute,delta,aspect){
  if(delta>=-32)return empty
  const {sun,stars}=nightSky(date,minute),center=stars[0]
  if(center.west<=0||center.alt<=5||sun.alt>=-8)return empty
  // Perspective about the horizon. Fade through haze, twilight and the
  // edges of the window. Stars behind the viewer never enter the picture.
  const focal=.45
  const cx=.5+focal*center.north/center.west/aspect
  const cy=.604-focal*center.up/center.west
  const fade=.58*smooth((center.alt-5)/19)*smooth((-sun.alt-8)/9)*
    smooth((-delta-32)/50)*smooth(min(cx,1-cx,cy)/.095)
  if(fade<=0)return empty
  const result=new Float32Array(21)
  // Keep a small enlargement about Alcyone so the shape survives on phones.
  stars.forEach(({north,west,up},i)=>{
   result[i*3]=cx+2.5*(.5+focal*north/west/aspect-cx)
   result[i*3+1]=cy+2.5*(.604-focal*up/west-cy)
   result[i*3+2]=fade*10**(-.20*(members[i][2]-2.87))
  })
  return result
 }
 function stopFor(date){
  const m=date.getUTCMonth()+1,d=date.getUTCDate()
  if(m===7&&d>=3&&d<=5)return 2
  if(m<3||m===12)return 5
  if(m<6)return 0
  if(m<9)return 1
  return m===11||m===10&&d>20?4:3
 }
 // The annual tour visits representative days, including the two harvest stages.
 const days=[[3,24],[6,21],[7,4],[9,26],[11,5],[12,21]]
 function visit(date,index){
  const [m,d]=days[index],old=stopFor(date)
  let y=date.getUTCFullYear()
  if(old===5&&date.getUTCMonth()===11&&index===0)y++
  if(old===0&&index===5)y--
  if(index===5&&old===5&&date.getUTCMonth()<2)y--
  return new Date(Date.UTC(y,m-1,d))
 }
 const cropYear=date=>date.getUTCFullYear()-(date.getUTCMonth()<2?1:0)
 // The family's first winter in Spencer, just before sunset.
 function arrival(){return {date:new Date(Date.UTC(1988,11,1)),minute:16*60+45}}
 function read(){
  try{
   const v=JSON.parse(sessionStorage.getItem(storeKey))
   if(v&&/^\d{4}-\d{2}-\d{2}$/.test(v.date)&&Number.isFinite(Date.parse(v.date))&&
      Number.isFinite(v.minute)&&v.minute>=0&&v.minute<=1440&&rates.includes(v.rate)){
    // Prior versions saved a single rate for the old day player.
    const mode=modes.includes(v.mode)?v.mode:'week'
    return {...v,mode,date:new Date(v.date)}
   }
  }catch{} // Some browsers disable storage for local files.
  return {...arrival(),mode:'week',rate:defaults.week,playing:true,year:false,corn:true,blue:true}
 }
 function save(state){
  try{sessionStorage.setItem(storeKey,JSON.stringify({...state,date:iso(state.date)}))}catch{}
 }
 return {now,arrival,nightSky,sisters,visit,stopFor,cropYear,iso,display,rates,read,save,
  modes,defaults,caps,secondsPerCycle,label,nextDate,includesFourth}
})()

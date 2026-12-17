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
 const rad=Math.PI/180,lat=43.14*rad,dec=24.2*rad
 const {sin,cos,atan2,asin,tan,min,max}=Math
 const empty=new Float32Array(21)
 let cachedHour,offset
 function sisters(date,minute,delta,aspect){
  if(delta>=-32)return empty
  // Convert simulated Central wall time to UTC, including summer time.
  const hour=+date+Math.floor(minute/60)*3600000
  if(hour!==cachedHour){
   const guess=hour+6*3600000,wall=now(new Date(guess))
   offset=guess-(+wall.date+wall.minute*60000);cachedHour=hour
  }
  const days=(+date+minute*60000+offset-Date.UTC(2000,0,1,12))/86400000
  // USNO approximate mean sidereal time, corrected for 95.15° W.
  const angle=(15*(18.697375+24.065709824279*days-3.783)-95.15)*rad
  const ha=atan2(sin(angle),cos(angle))
  const altitude=asin(sin(lat)*sin(dec)+cos(lat)*cos(dec)*cos(ha))/rad
  if(altitude<=4)return empty
  const fade=min(1,(-delta-32)/53,(altitude-4)/15)
  const q=atan2(sin(ha),tan(lat)*cos(dec)-sin(dec)*cos(ha))
  // Compress the arc into the gap in the canopy and enlarge the pattern.
  const cx=.715+.09*ha,cy=.545-altitude*.00358
  const span=.102*min(1,aspect*.96)
  const result=new Float32Array(21)
  members.forEach(([ra,d,mag],i)=>{
   const x=(3.783-ra)*15*cos(dec),y=24.2-d
   result[i*3]=cx+span*(x*cos(q)-y*sin(q))/aspect
   result[i*3+1]=cy+span*(x*sin(q)+y*cos(q))
   result[i*3+2]=fade*10**(-.13*(mag-2.87))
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
  return {...now(),mode:'week',rate:defaults.week,playing:true,year:false,corn:true,blue:true}
 }
 function save(state){
  try{sessionStorage.setItem(storeKey,JSON.stringify({...state,date:iso(state.date)}))}catch{}
 }
 return {now,sisters,visit,stopFor,cropYear,iso,display,rates,read,save,
  modes,defaults,caps,secondsPerCycle,label,nextDate,includesFourth}
})()

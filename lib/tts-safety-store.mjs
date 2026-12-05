import {createHash,randomBytes,randomUUID,timingSafeEqual} from 'node:crypto';
import {safeSharedVocabularyCandidate} from './tts-moderation.mjs';

const ROOT='nebulaTtsSafety/v1';
const hash=value=>createHash('sha256').update(String(value)).digest('hex');
const hex=n=>randomBytes(n).toString('hex');
const safeEqual=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===64&&b.length===64&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
const issue=(code,status=400)=>Object.assign(Error(code),{code,status});
const TTS_DEFAULTS={strictness:'balanced',allowOtherLanguages:false,allowEmoji:true,allowSlang:true,skipLinks:true,userCooldownSeconds:0,duplicateWindowSeconds:5,maxSpeechLength:280,readUsername:'off',usernameEmoji:false,maxUsernameEmoji:2,pronunciationGuide:'',allowWords:[],blockKeywords:[],trustedUsers:[],userVoices:{},allowPlatformAnnouncements:false,alertMessage:'Moderators, please review a flagged chat message.',voiceURI:'',voiceName:'',voiceLang:'',voiceRate:1,voiceVolume:1,browserSpeechBackup:true,speechOutput:'studio'};
const SHARED_VOCAB_CACHE=new WeakMap(),SHARED_VOCAB_CACHE_MS=5*60*1000,SHARED_VOCAB_MIN_ACCOUNTS=5,SHARED_VOCAB_MAX=5000;
const TTS_PLUS_CACHE=new WeakMap(),TTS_PLUS_CACHE_MS=60*1000;

export function createTtsSafetyStore(db,{now=Date.now}={}){return {
 async ttsCreateSession(installationHash,ipHash,time=now()){
  // Allow normal creators to refresh or recreate connections without a daily quota.
  // Keep only a short burst guard so the public endpoint cannot be hammered to fill RTDB.
  const rate=db.ref(ROOT+'/setupBurst/'+ipHash);let resetsAt=time+60000;
  const limited=await rate.transaction(old=>{const active=old&&Number(old.resetAt)>time?old:{count:0,resetAt:time+60000};resetsAt=Number(active.resetAt);if((active.count||0)>=10)return;return {...active,count:(active.count||0)+1};},undefined,false);
  if(!limited.committed)throw Object.assign(issue('SETUP_BURST_LIMIT',429),{resetsAt});
  const id=hex(12),secret=hex(32),overlayToken=hex(32),key='nb_tts_'+id+'_'+secret,session={id,installationHash,secretHash:hash(key),overlayToken,createdAt:time,expiresAt:time+30*86400000,usage:{}};
  await db.ref(ROOT+'/sessions/'+id).set(session);
  await db.ref(ROOT+'/overlaySessions/'+overlayToken).set({sessionId:id,expiresAt:session.expiresAt});
  return {key,sessionId:id,overlayToken,expiresAt:session.expiresAt};
 },
 async ttsAuthenticate(key,time=now()){
  const m=typeof key==='string'&&key.match(/^nb_tts_([a-f0-9]{24})_([a-f0-9]{64})$/);if(!m)return null;
  const s=(await db.ref(ROOT+'/sessions/'+m[1]).get()).val();if(!s||s.expiresAt<=time||s.revokedAt||!safeEqual(s.secretHash,hash(key)))return null;
  return {id:s.id,owner:s.owner||null,ownerTier:s.ownerTier||'normal',createdAt:s.createdAt,expiresAt:s.expiresAt,overlayToken:s.overlayToken,aiEnabled:s.aiEnabled===true,model:s.model||'nebula-open'};
 },
 async ttsUse(id,time=now()){
  const ref=db.ref(ROOT+'/sessions/'+id),hour=Math.floor(time/3600000),start=hour-119;
  let remaining=0,resetsAt=null,quotaReached=false;
  const countUsage=usage=>Object.entries(usage||{}).filter(([h])=>Number(h)>=start&&Number(h)<=hour).reduce((n,[,count])=>n+(Number(count)||0),0);
  // Warm this serverless instance's RTDB cache before starting the transaction.
  // If its first updater sees the default null cache, returning undefined would
  // abort before Firebase can reconcile the already-created session record.
  const initial=(await ref.get()).val();
  // Return a new record rather than mutating the RTDB transaction snapshot. The
  // Admin SDK may retry an updater; mutations can leak across retries and cause
  // an update to be treated as an aborted transaction.
  for(let attempt=0;attempt<3;attempt++){
   quotaReached=false;
   const r=await ref.transaction(current=>{
    // When a serverless instance has no local RTDB value, seed its first
    // transaction attempt from the read above instead of aborting on null.
    const state=current||initial;
    if(!state)return;
    if(state.expiresAt<=time||state.revokedAt)return;
    const usage={...(state.usage||{})};
    for(const h of Object.keys(usage))if(Number(h)<start)delete usage[h];
    const used=countUsage(usage),usedHours=Object.keys(usage).filter(h=>Number(usage[h])>0).map(Number),nextReset=usedHours.length?(Math.min(...usedHours)+120)*3600000:null;
    if(used>=11000){quotaReached=true;remaining=0;resetsAt=nextReset;return;}
    usage[hour]=(Number(usage[hour])||0)+1;
    remaining=11000-used-1;resetsAt=nextReset||((hour+120)*3600000);
    return {...state,usage};
   },undefined,false);
   if(r.committed)return {remaining,resetsAt};
   let current=r.snapshot.val();
   // A transaction may abort with an empty local snapshot while the record is
   // still readable from RTDB. Re-read before treating a live key as invalid.
   if(!current)current=(await ref.get()).val();
   if(!current||current.expiresAt<=time||current.revokedAt)throw issue('INVALID_TTS_KEY',401);
   if(quotaReached||countUsage(current.usage)>=11000){const usedHours=Object.keys(current.usage||{}).filter(h=>Number(current.usage[h])>0&&Number(h)>=start&&Number(h)<=hour).map(Number);remaining=0;resetsAt=usedHours.length?(Math.min(...usedHours)+120)*3600000:null;throw Object.assign(issue('TTS_LIMIT',429),{remaining,resetsAt});}
  }
  throw issue('TTS_STORAGE_BUSY',503);
 },
 async ttsReviewStarterStatus(owner,time=now()){
  const day=Math.floor(time/86400000);if(!owner)return {used:0,limit:35,remaining:0,active:false,resetsAt:(day+1)*86400000};const state=(await db.ref(ROOT+'/reviewStarter/'+owner).get()).val(),used=state?.day===day?Math.max(0,Number(state.count)||0):0;
  return {used,limit:35,remaining:Math.max(0,35-used),active:used<35,resetsAt:(day+1)*86400000};
 },
 async ttsReviewStarterUse(owner,time=now()){
  if(!owner)return {included:false,...await this.ttsReviewStarterStatus(owner,time)};
  const day=Math.floor(time/86400000),ref=db.ref(ROOT+'/reviewStarter/'+owner);let used=0;
  for(let attempt=0;attempt<3;attempt++){
   const result=await ref.transaction(old=>{const count=old?.day===day?Math.max(0,Number(old.count)||0):0;if(count>=35){used=count;return;}used=count+1;return {day,count:used,updatedAt:time};},undefined,false);
   if(result.committed)return {included:true,used,limit:35,remaining:Math.max(0,35-used),active:used<35,resetsAt:(day+1)*86400000};
   const current=result.snapshot.val()||(await ref.get()).val();used=current?.day===day?Math.max(0,Number(current.count)||0):0;
   if(used>=35)return {included:false,used,limit:35,remaining:0,active:false,resetsAt:(day+1)*86400000};
  }
  throw issue('TTS_STORAGE_BUSY',503);
 },
 async ttsSharedVocabulary(time=now()){
  const cached=SHARED_VOCAB_CACHE.get(db);if(cached&&cached.expiresAt>time)return cached.words;
  const saved=(await db.ref(ROOT+'/sharedVocabulary/approved').get()).val()||{},words=Object.entries(saved).filter(([word,record])=>/^[a-z]{2,24}$/.test(word)&&(record===true||Number.isFinite(Number(record?.approvedAt)))).sort((a,b)=>(Number(b[1]?.approvedAt)||0)-(Number(a[1]?.approvedAt)||0)).slice(0,SHARED_VOCAB_MAX).map(([word])=>word);
  SHARED_VOCAB_CACHE.set(db,{words,expiresAt:time+SHARED_VOCAB_CACHE_MS});return words;
 },
 async ttsSharedVocabularyVote(value,owner,time=now()){
  const word=safeSharedVocabularyCandidate(value);if(!word||!owner)return {recorded:false,approved:false};const known=await this.ttsSharedVocabulary(time);if(known.length>=SHARED_VOCAB_MAX&&!known.includes(word))return {recorded:false,approved:false,word,reason:'vocabulary-full'};
  const voter=hash(owner),candidateRef=db.ref(ROOT+'/sharedVocabulary/candidates/'+word),current=(await candidateRef.get()).val();
  if(current?.status==='approved'||current?.voters?.[voter])return {recorded:false,approved:current?.status==='approved',word};
  const day=Math.floor(time/86400000),rateRef=db.ref(ROOT+'/sharedVocabulary/contributions/'+voter);let allowed=false;
  const rate=await rateRef.transaction(old=>{const count=old?.day===day?Math.max(0,Number(old.count)||0):0;if(count>=10)return;allowed=true;return {day,count:count+1,updatedAt:time};},undefined,false);
  if(!rate.committed||!allowed)return {recorded:false,approved:false,word};
  let approved=false,voteCount=0;
  const saved=await candidateRef.transaction(old=>{
   if(old?.status==='approved'){approved=true;voteCount=Number(old.approvalCount)||SHARED_VOCAB_MIN_ACCOUNTS;return old;}
   const voters={...(old?.voters||{})};for(const [id,at]of Object.entries(voters))if(time-Number(at)>30*86400000)delete voters[id];if(voters[voter]){voteCount=Object.keys(voters).length;return old;}
   voters[voter]=time;voteCount=Object.keys(voters).length;
   if(voteCount>=SHARED_VOCAB_MIN_ACCOUNTS){approved=true;return {word,status:'approved',approvalCount:voteCount,approvedAt:time};}
   return {word,status:'pending',approvalCount:voteCount,firstSeenAt:old?.firstSeenAt||time,lastSeenAt:time,voters};
  },undefined,false);
  if(saved.committed&&approved){await db.ref(ROOT+'/sharedVocabulary/approved/'+word).set({approvedAt:time});SHARED_VOCAB_CACHE.delete(db);}
  return {recorded:saved.committed,approved,word,approvalCount:voteCount,required:SHARED_VOCAB_MIN_ACCOUNTS};
 },
 async ttsUsage(id,time=now()){
  const s=(await db.ref(ROOT+'/sessions/'+id).get()).val();if(!s||s.expiresAt<=time||s.revokedAt)throw issue('INVALID_TTS_KEY',401);
  const hour=Math.floor(time/3600000),start=hour-119,entries=Object.entries(s.usage||{}).filter(([h])=>Number(h)>=start&&Number(h)<=hour&&Number(h)>=0),used=entries.reduce((n,[,c])=>n+(Number(c)||0),0),usedHours=entries.filter(([,c])=>Number(c)>0).map(([h])=>Number(h));
  return {messages:used,limit:11000,remaining:Math.max(0,11000-used),windowHours:120,resetAt:usedHours.length?(Math.min(...usedHours)+120)*3600000:null,expiresAt:s.expiresAt,aiEnabled:s.aiEnabled===true,model:s.model||'nebula-open',reviewStarter:await this.ttsReviewStarterStatus(s.owner,time)};
 },
 async ttsAppendFlag(id,event,time=now()){
  const old=await db.ref(ROOT+'/events/'+id).orderByChild('expiresAt').endAt(time).limitToFirst(100).get();if(old.exists()){const remove={};for(const key of Object.keys(old.val()||{}))remove[ROOT+'/events/'+id+'/'+key]=null;await db.ref().update(remove);}
  const ref=db.ref(ROOT+'/events/'+id+'/'+event.eventId),record={...event,expiresAt:time+7*86400000};
  await ref.set(record);const s=(await db.ref(ROOT+'/sessions/'+id).get()).val();if(s?.owner)await db.ref(ROOT+'/ownerEvents/'+s.owner+'/'+id+'/'+event.eventId).set({at:event.at,expiresAt:record.expiresAt});
  return record;
 },
 async ttsClaim(id,owner,time=now(),ownerTier='normal'){
  const ref=db.ref(ROOT+'/sessions/'+id),initial=(await ref.get()).val();if(!initial||initial.expiresAt<=time||initial.revokedAt)throw issue('TTS_CONNECTION_NOT_FOUND',404);if(initial.owner&&initial.owner!==owner)throw issue('TTS_CONNECTION_ALREADY_LINKED',409);
  if(initial.owner===owner&&initial.ownerTier===ownerTier){await db.ref(ROOT+'/ownerEvents/'+owner+'/'+id).set({claimedAt:initial.claimedAt||time,sessionExpiresAt:initial.expiresAt});await db.ref(ROOT+'/announcementLinked/'+owner).set({updatedAt:time});return true;}
  let claimed=null;
  for(let attempt=0;attempt<3;attempt++){
   const result=await ref.transaction(current=>{const session=current||initial;if(!session||session.expiresAt<=time||session.revokedAt||session.owner&&session.owner!==owner)return;claimed={...session,owner,ownerTier,claimedAt:time};return claimed;},undefined,false);
   if(result.committed){claimed=result.snapshot.val();break;}
   let current=result.snapshot.val();if(!current)current=(await ref.get()).val();if(!current||current.expiresAt<=time||current.revokedAt)throw issue('TTS_CONNECTION_NOT_FOUND',404);if(current.owner&&current.owner!==owner)throw issue('TTS_CONNECTION_ALREADY_LINKED',409);
   if(attempt===2)throw issue('TTS_SESSION_CLAIM_FAILED',409);
  }
  await db.ref(ROOT+'/ownerEvents/'+owner+'/'+id).set({claimedAt:time,sessionExpiresAt:claimed.expiresAt});await db.ref(ROOT+'/announcementLinked/'+owner).set({updatedAt:time});return true;
 },
 async ttsRecover(owner,time=now()){
  const linked=(await db.ref(ROOT+'/ownerEvents/'+owner).get()).val()||{};
  const candidates=[];
  for(const [id,meta]of Object.entries(linked)){
   if(!meta||Number(meta.sessionExpiresAt)<=time)continue;
   const session=(await db.ref(ROOT+'/sessions/'+id).get()).val();
   if(session?.owner===owner&&!session.revokedAt&&session.expiresAt>time)candidates.push({id,session});
  }
  candidates.sort((a,b)=>(Number(b.session.createdAt)||0)-(Number(a.session.createdAt)||0));
  const selected=candidates[0];if(!selected)throw issue('TTS_CONNECTION_NOT_FOUND',404);
  const secret=hex(32),key='nb_tts_'+selected.id+'_'+secret,ref=db.ref(ROOT+'/sessions/'+selected.id);let saved,initial=selected.session;
  for(let attempt=0;attempt<3;attempt++){
   const result=await ref.transaction(current=>{const session=current||initial;if(!session||session.owner!==owner||session.revokedAt||session.expiresAt<=time)return;saved={...session,secretHash:hash(key),credentialRotatedAt:time};return saved;},undefined,false);
   if(result.committed){saved=result.snapshot.val();break;}
   let current=result.snapshot.val();if(!current)current=(await ref.get()).val();if(!current||current.owner!==owner||current.revokedAt||current.expiresAt<=time)throw issue('TTS_CONNECTION_NOT_FOUND',404);
   if(attempt===2)throw issue('TTS_STORAGE_BUSY',503);
  }
  return {apiKey:key,overlayUrl:`https://scriptnovaa.com/tts-safety/overlay/#token=${saved.overlayToken}`,expiresAt:saved.expiresAt};
 },
 async ttsOwnerEvents(owner,time=now()){
  const sessions=(await db.ref(ROOT+'/ownerEvents/'+owner).get()).val()||{},out=[];
  for(const [id,meta]of Object.entries(sessions)){if(meta?.sessionExpiresAt<=time)continue;const records=(await db.ref(ROOT+'/events/'+id).get()).val()||{};for(const [eventId,e]of Object.entries(records))if(e.expiresAt>time)out.push({...e,eventId});}
  return out.sort((a,b)=>b.at-a.at).slice(0,200);
 },
 async ttsSetPlus(owner,enabled,by,time=now(),expiresAt=null){
  await db.ref(ROOT+'/plus/'+owner).set({enabled:enabled===true,by,at:time,...(expiresAt?{expiresAt}:{} )});
  TTS_PLUS_CACHE.get(db)?.delete(owner);
 },
 async ttsPreferences(owner){
  if(!owner)return {...TTS_DEFAULTS};
  const saved=(await db.ref(ROOT+'/preferences/'+owner).get()).val();
  return {...TTS_DEFAULTS,...(saved&&typeof saved==='object'?saved:{})};
 },
 async ttsSetPreferences(owner,settings,time=now()){
  await db.ref(ROOT+'/preferences/'+owner).set({...settings,updatedAt:time});
  if(settings.allowPlatformAnnouncements===true)await db.ref(ROOT+'/announcementOptIn/'+owner).set({updatedAt:time});else await db.ref(ROOT+'/announcementOptIn/'+owner).remove();
  return {...settings};
 },
 async ttsAnnouncementNotices(time=now()){
  return Object.values((await db.ref(ROOT+'/announcements').get()).val()||{}).filter(item=>item.status==='published'&&item.channels?.dashboard===true&&(!item.expiresAt||item.expiresAt>time)).sort((a,b)=>b.createdAt-a.createdAt).slice(0,20).map(({id,title,message,type,createdAt,expiresAt,channels,bypassOptIn})=>({id,title,message,type,createdAt,expiresAt,channels,bypassOptIn:bypassOptIn===true}));
 },
 async ttsAnnouncementList(){return Object.values((await db.ref(ROOT+'/announcements').get()).val()||{}).sort((a,b)=>b.createdAt-a.createdAt).slice(0,100);},
 async ttsAnnouncementCreate(input,actor,time=now()){
  const id=hex(16),record={id,title:input.title.trim(),message:input.message.trim(),type:input.type,channels:input.channels,voiceMode:input.voiceMode,voice:input.voice||null,bypassOptIn:input.bypassOptIn===true,dashboardFallback:input.dashboardFallback===true,createdAt:time,expiresAt:input.expiresAt,status:'published',createdBy:actor};
  const ref=db.ref(ROOT+'/announcements'),result=await ref.transaction(old=>{const all=old||{};for(const [key,item]of Object.entries(all))if(item.status==='archived'||item.expiresAt&&item.expiresAt<=time)delete all[key];if(Object.keys(all).length>=100)return;all[id]=record;return all;},undefined,false);
  if(!result.committed)throw issue('TTS_ANNOUNCEMENT_LIMIT',409);
  return {id,title:record.title,message:record.message,type:record.type,channels:record.channels,voiceMode:record.voiceMode,bypassOptIn:record.bypassOptIn,createdAt:time,expiresAt:record.expiresAt,status:record.status};
 },
 async ttsAnnouncementArchive(id,time=now()){
  const ref=db.ref(ROOT+'/announcements/'+id),result=await ref.transaction(old=>old&&old.status!=='archived'?{...old,status:'archived',archivedAt:time}:undefined,undefined,false);if(!result.committed)throw issue('TTS_ANNOUNCEMENT_NOT_FOUND',404);
 },
 async ttsAnnouncementFallbackDashboard(id,time=now()){
  const ref=db.ref(ROOT+'/announcements/'+id),result=await ref.transaction(old=>old&&old.status==='published'?{...old,channels:{...old.channels,dashboard:true},dashboardFallbackAppliedAt:time}:undefined,undefined,false);return result.committed;
 },
 async ttsAnnouncementBroadcast(announcement,voiceMode,platformVoice,time=now(),bypassOptIn=false){
  const audience=(await db.ref(bypassOptIn?ROOT+'/ownerEvents':ROOT+'/announcementOptIn').get()).val()||{};let queued=0,offline=0,notReady=0,failed=0;const failureReasons={};
  for(const owner of Object.keys(audience)){
   let stage='load-preferences';try{
    const prefs=await this.ttsPreferences(owner);if(!bypassOptIn&&prefs.allowPlatformAnnouncements!==true)continue;
    stage='find-linked-overlay';const metas=(await db.ref(ROOT+'/ownerEvents/'+owner).get()).val()||{};let best=null,sawLiveButNotReady=false;
    for(const [sessionId,meta]of Object.entries(metas)){
     if(!meta||Number(meta.sessionExpiresAt)<=time)continue;const session=(await db.ref(ROOT+'/sessions/'+sessionId).get()).val();if(!session||session.owner!==owner||session.revokedAt||session.expiresAt<=time)continue;
     if(typeof session.overlayToken!=='string'||!/^[a-f0-9]{64}$/.test(session.overlayToken))continue;stage='check-overlay-status';const status=(await db.ref('nebulaTtsOverlay/v1/'+session.overlayToken+'/status').get()).val()||{};if(Number(status.lastSeenAt)<=time-45000)continue;
     const expectedOutput=prefs.speechOutput==='browser'?'browser':'studio';if(status.outputMode&&status.outputMode!==expectedOutput||expectedOutput==='browser'&&status.readyToSpeak!==true){sawLiveButNotReady=true;continue;}
     if(!best||Number(status.lastSeenAt)>best.lastSeenAt)best={session,lastSeenAt:Number(status.lastSeenAt)};
    }
    if(!best){if(sawLiveButNotReady)notReady++;else offline++;continue;}
    const voice=voiceMode==='platform'?platformVoice:{voiceURI:prefs.voiceURI,voiceName:prefs.voiceName,voiceLang:prefs.voiceLang};
    stage='publish-overlay-queue';await this.ttsOverlayPublish(best.session.overlayToken,{id:randomUUID(),createdAt:time,text:announcement.message,kind:'platform_announcement',bypassOptIn,voice,voiceOverride:voiceMode==='platform',browserSpeechBackup:prefs.browserSpeechBackup!==false},time);queued++;
   }catch(error){failed++;const code=String(error?.code||error?.name||'QUEUE_ERROR').replace(/[^A-Za-z0-9_-]/g,'').slice(0,48)||'QUEUE_ERROR',key=stage+':'+code;failureReasons[key]=(failureReasons[key]||0)+1;}
  }
  return {queued,offline,notReady,failed,audienceAccounts:Object.keys(audience).length,bypassOptIn,failureReasons};
 },
 async ttsHasPlus(owner,time=now()){
  if(!owner)return false;let cache=TTS_PLUS_CACHE.get(db);if(!cache){cache=new Map();TTS_PLUS_CACHE.set(db,cache);}const cached=cache.get(owner);if(cached&&cached.expiresAt>time)return cached.enabled;const [g,billing,reward,gift]=await Promise.all([db.ref(ROOT+'/plus/'+owner).get(),db.ref('nebulaBilling/v1/users/'+owner).get(),db.ref('nebulaPlusRewards/v1/'+owner).get(),db.ref('nebulaBilling/v1/gifts/'+owner+'/nebula-plus').get()]);const grant=g.val(),plans=billing.val()?.plans||{},paid=plans['nebula-plus'],gifted=gift.val(),enabled=grant?.enabled===true&&(!grant.expiresAt||grant.expiresAt>time)||paid?.status==='active'&&Number.isSafeInteger(paid.currentPeriodEnd)&&paid.currentPeriodEnd>time||reward.val()?.status==='active'||gifted?.status==='active'&&Number.isSafeInteger(gifted.expiresAt)&&gifted.expiresAt>time;if(cache.size>=2000)cache.delete(cache.keys().next().value);cache.set(owner,{enabled,expiresAt:time+TTS_PLUS_CACHE_MS});return enabled;
 },
 async ttsSpamGuard(id,username,text,settings={},time=now()){
  const cooldown=Math.max(0,Math.min(30,Number(settings.userCooldownSeconds)||0)),duplicate=Math.max(0,Math.min(60,Number(settings.duplicateWindowSeconds)||0));if(!cooldown&&!duplicate)return null;
  const viewer=hash(String(username||'viewer').normalize('NFKC').trim().toLowerCase()),message=hash(String(text).normalize('NFKC').trim().replace(/\s+/g,' ').toLowerCase()),ref=db.ref(ROOT+'/spamGuard/'+id);let reason=null;
  await ref.transaction(old=>{const state=old||{viewers:{},messages:{}},viewers={...(state.viewers||{})},messages={...(state.messages||{})},windowMs=Math.max(cooldown*1000,duplicate*1000);for(const [key,at]of Object.entries(viewers))if(time-Number(at)>windowMs)delete viewers[key];for(const [key,at]of Object.entries(messages))if(time-Number(at)>windowMs)delete messages[key];
   if(cooldown&&Number(viewers[viewer])&&time-Number(viewers[viewer])<cooldown*1000){reason='viewer_cooldown';return;}
   if(duplicate&&Number(messages[message])&&time-Number(messages[message])<duplicate*1000){reason='duplicate_message';return;}
   if(cooldown)viewers[viewer]=time;if(duplicate)messages[message]=time;
   const trim=map=>{const entries=Object.entries(map);if(entries.length<=2000)return map;entries.sort((a,b)=>Number(a[1])-Number(b[1]));return Object.fromEntries(entries.slice(-2000));};return {viewers:trim(viewers),messages:trim(messages),updatedAt:time};
  },undefined,false);return reason;
 },
 async ttsSettings(id,settings){
  const ref=db.ref(ROOT+'/sessions/'+id);let initial=(await ref.get()).val();
  if(!initial||initial.expiresAt<=settings.at||initial.revokedAt)throw issue('INVALID_TTS_KEY',401);
  for(let attempt=0;attempt<3;attempt++){
   const result=await ref.transaction(current=>{const session=current||initial;if(!session||session.expiresAt<=settings.at||session.revokedAt)return;return {...session,aiEnabled:settings.aiEnabled,model:settings.model,updatedAt:settings.at};},undefined,false);
   if(result.committed){const saved=result.snapshot.val();return {aiEnabled:saved.aiEnabled,model:saved.model};}
   let current=result.snapshot.val();if(!current)current=(await ref.get()).val();
   if(!current||current.expiresAt<=settings.at||current.revokedAt)throw issue('INVALID_TTS_KEY',401);
   if(current.aiEnabled===settings.aiEnabled&&current.model===settings.model)return {aiEnabled:current.aiEnabled,model:current.model};
   initial=current;
  }
  throw issue('TTS_STORAGE_BUSY',503);
 },
 async ttsOverlayConfig(token,time=now()){
  const entry=(await db.ref(ROOT+'/overlaySessions/'+token).get()).val();if(!entry||entry.expiresAt<=time)return null;
  const session=(await db.ref(ROOT+'/sessions/'+entry.sessionId).get()).val();if(!session||session.revokedAt||session.expiresAt<=time||session.overlayToken!==token)return null;
  return {token,sessionId:session.id,expiresAt:session.expiresAt,owner:session.owner||null};
 },
 async ttsOverlaySession(token,time=now()){
  const entry=(await db.ref(ROOT+'/overlaySessions/'+token).get()).val();if(!entry||entry.expiresAt<=time)return null;
  const session=(await db.ref(ROOT+'/sessions/'+entry.sessionId).get()).val();if(!session||session.revokedAt||session.expiresAt<=time||session.overlayToken!==token)return null;
  return {id:session.id,owner:session.owner||null,ownerTier:session.ownerTier||'normal',expiresAt:session.expiresAt};
 },
 async ttsOverlayPublish(token,entry,time=now()){
  const ref=db.ref('nebulaTtsOverlay/v1/'+token+'/queue');
  const result=await ref.transaction(old=>{const q=old||{};for(const [id,e]of Object.entries(q))if(!e||e.expiresAt<=time)delete q[id];q[entry.id]={...entry,expiresAt:time+120000};const ids=Object.keys(q).sort((a,b)=>(q[a]?.createdAt||0)-(q[b]?.createdAt||0));while(ids.length>20)delete q[ids.shift()];return q;},undefined,false);if(!result.committed)throw issue('TTS_QUEUE_WRITE_FAILED',503);
 },
 async ttsOverlayClaim(token,eventId,claimId,time=now()){
  if(!/^[a-f0-9-]{36}$/i.test(eventId)||!/^[a-f0-9]{32}$/.test(claimId))throw issue('INVALID_EVENT_ID');
  const ref=db.ref('nebulaTtsOverlay/v1/'+token+'/queue/'+eventId);let initial=(await ref.get()).val();
  if(!initial||Number(initial.expiresAt)<=time)return false;
  for(let attempt=0;attempt<3;attempt++){
   const result=await ref.transaction(current=>{
    const item=current||initial;
    if(!item||Number(item.expiresAt)<=time)return;
    if(Number(item.claimUntil)>time&&item.claimId!==claimId)return;
    return {...item,claimId,claimUntil:time+90000};
   },undefined,false);
   if(result.committed){const item=result.snapshot.val();return item?.claimId===claimId&&Number(item.claimUntil)>time;}
   let current=result.snapshot.val();if(!current)current=(await ref.get()).val();
   if(!current||Number(current.expiresAt)<=time)return false;
   if(Number(current.claimUntil)>time&&current.claimId!==claimId)return false;
   initial=current;
  }
  return false;
 },
 async ttsOverlayClaimedItem(token,eventId,claimId,time=now()){
  if(!/^[a-f0-9-]{36}$/i.test(eventId)||!/^[a-f0-9]{32}$/.test(claimId))return null;const item=(await db.ref('nebulaTtsOverlay/v1/'+token+'/queue/'+eventId).get()).val();
  return item&&item.claimId===claimId&&Number(item.claimUntil)>time&&Number(item.expiresAt)>time?item:null;
 },
 async ttsOverlayQueuedItem(token,eventId,time=now()){
  if(!/^[a-f0-9-]{36}$/i.test(eventId))return null;const item=(await db.ref('nebulaTtsOverlay/v1/'+token+'/queue/'+eventId).get()).val();return item&&Number(item.expiresAt)>time?item:null;
 },
 async ttsOverlayHeartbeat(token,{state='ready',eventId=null,result=null,error=null,voiceName=null,outputMode=null,readyToSpeak=null}={},time=now()){
  const allowed=['ready','speaking','error'];if(!allowed.includes(state))throw issue('INVALID_OVERLAY_STATE');
  const ref=db.ref('nebulaTtsOverlay/v1/'+token+'/status'),old=(await ref.get()).val()||{};
  const status={state,lastSeenAt:time,...(eventId?{lastEventId:eventId}:{}),...(result?{lastResult:result,lastCompletedAt:time}:{}),...(voiceName?{lastVoiceName:String(voiceName).slice(0,120)}:{}),...(error?{lastError:String(error).slice(0,120)}:result==='played'?{lastError:null}:{}),...(outputMode?{outputMode}:{}),...(typeof readyToSpeak==='boolean'?{readyToSpeak}:{})};
  await ref.set({...old,...status});return status;
 },
 async ttsOverlayStatus(token,time=now()){
  const status=(await db.ref('nebulaTtsOverlay/v1/'+token+'/status').get()).val()||{};
  return {online:Number(status.lastSeenAt)>time-45000,state:status.state||'offline',lastSeenAt:Number(status.lastSeenAt)||null,lastEventId:status.lastEventId||null,lastResult:status.lastResult||null,lastCompletedAt:Number(status.lastCompletedAt)||null,lastError:status.lastError||null,lastVoiceName:status.lastVoiceName||null,outputMode:status.outputMode||null,readyToSpeak:typeof status.readyToSpeak==='boolean'?status.readyToSpeak:null};
 },
 async ttsOverlayAck(token,eventId,{played=false,error=null,claimId=null,voiceName=null}={},time=now()){
  if(!/^[a-f0-9-]{36}$/i.test(eventId))throw issue('INVALID_EVENT_ID');
  const ref=db.ref('nebulaTtsOverlay/v1/'+token+'/queue/'+eventId),initial=(await ref.get()).val();
  const result=await ref.transaction(current=>{const item=current||initial;if(!item||!claimId||item.claimId!==claimId)return;return null;},undefined,false);
  if(!result.committed)throw issue('OVERLAY_CLAIM_REQUIRED',409);
  await this.ttsOverlayHeartbeat(token,{state:played?'ready':'error',eventId,result:played?'played':'failed',error:played?null:error||'Speech playback failed.',...(voiceName?{voiceName}:{})},time);
 },
 async ttsOverlayRevoke(id,time=now()){
  const ref=db.ref(ROOT+'/sessions/'+id),old=(await ref.get()).val();if(!old)throw issue('INVALID_TTS_KEY',401);
  await ref.transaction(s=>s?{...s,revokedAt:time}:null,undefined,false);await db.ref(ROOT+'/overlaySessions/'+old.overlayToken).remove();await db.ref('nebulaTtsOverlay/v1/'+old.overlayToken).remove();
 }
};}

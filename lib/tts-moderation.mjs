import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const WORDS=new Set(readFileSync(fileURLToPath(new URL('./data-en-US.txt',import.meta.url)),'utf8').split(/\r?\n/).map(s=>s.trim().toLowerCase()).filter(Boolean));
const BLOCKED=new Set([
 'ass','arse','asshole','bastard','bitch','bollocks','bullshit','cunt','damn','dick','dickhead','douche','fack','fag','faggot','fuck','fucker','fucking','motherfucker','nigga','nigger','piss','prick','pussy','shit','slut','spic','twat','whore','wop',
 'kike','chink','gook','wetback','beaner','coon','cracker','retard','tranny','dyke','fairy','heeb','raghead','towelhead','zipperhead'
]);
const SAFE_SLANG=new Set(['wsg','wsp','sup','yo','lol','lmao','rofl','brb','btw','omg','idk','imo','imho','ngl','fr','rn','wyd','wya','hbu','ikr','tbh','gg','ggs','wp','ez','afk','irl','smh','lowkey','highkey','sus','sheesh','bet','lit','vibe','vibes','bro','bruh','nah','yep','yup','yall','tho','gonna','wanna','gotta','kinda','sorta','wassup','hello','hey','hiya','wyll','fs','ong','cap','nocap','mid','fire','ate','slay','periodt','queen','bestie','goat','goated','valid','finna','lemme','heya','yass','yaaas','k','kk','omw','lmk','nvm','fwiw','tbf','icymi','pov','asmr','mvp','pog','poggers','uwu','kitty','kitties','mhm','mmhmm','yup','yuh','sheesh','oop','oof','bruh','bruv','fam','gang','homie','chill','chillin','yolo','btw','irl','tldr','afaik','asap','fomo','iykyk','jk','jkjk','lmk','smh','tfw','tmi','tbh','ty','tysm','ily','ily2','hbd','ggwp','glhf','nt','rip','w','wth','nahh','yasss','slayyy','period','periodt','besties','queen','kween','iconic','vibing','vibin','flex','flexing','cringe','cringey','sus','sussy','goofy','goofball','rizz','rizzler','skibidi','sigma','aura','based','delulu','simp','stan','staning','staned','ship','shipping','canon','lore','mood','same','real','valid','bet','sayless','say','facts','frfr','onGod','ong','nope','yup','yessir','lessgo','letsg','letsgo','banger','bangers','bop','bops','bussin','slaps','slaps','fireee','goated','ateee','ate','eating','queen','king','legend','legendary','yapping','yap','yapper','suspect','suspect','troll','trolling','trolled','ggs','ggez','ezpz','pog','poggers','based','cracked','clutch','carry','carried','nerf','buff','npc','afk','brb','re','dc','lag','lagging','queue','queued','stream','streamer','chat','chatter','mod','mods','modded','sub','subs','follow','follower','raid','raided','gift','gifts','emote','emotes','lurk','lurking','lurked','welcome','welcomee','hype','hyped','hypee','letsgo','lessgo','yoooo','heyyy','hiiii','hellooo','kitties','puppy','pup','doggo','bestie','besties','haha','hehe','hahaha','ahahaha','hehehe','ueheh']);
const SAFE_SLANG_EXTRA=new Set(['yello','heyo','yoyo','heya','heyyo','hiii','hellooo','helloooo','yess','yesss','nooo','nahhh','whee','woo','wooo','yeet','yeeted','yeeting','glowup','unhinged','wholesome','icon','vibey','comfy','cozy','squad','streaming','chatting','chatty','welp','bruhhh','brooo','yuhh','periodddd','kitties','kitty','pupper','doggo','yay','yaay','yayy','whoa','woah','supers','hiiiie','heyyy','heyyyy','hiiiiii','yooooo','yassss','gooo','lessgoo','letsgooo','wsggg','dev','devs']);
const isSafeSlang=word=>SAFE_SLANG.has(word)||SAFE_SLANG_EXTRA.has(word);
for(const word of ['bffr','fyp','gng','grwm','oomf','oomfs','moot','moots','mutual','mutuals','pookie','pookiebear','cutie','cutesy','yoo','hii','helo','ello','heloo','wassup','wtw','myb','mb','dw','nbs','lfg','ggwp','goated','lockedin','sidequest','maincharacter','womp','wompwomp','welcomm','welcome','tysm','tysmmm','yur','ye','yessir','yesmaam','yessss','nahhh','nahhhh','nopeee','noooo','yooo','yooooo','hiiii','hiiiiii','heyyyy','heyyyyy','helloooo','hellooooo','wsggg','wspgg','yelloo','yellooo','yelloooo'])SAFE_SLANG_EXTRA.add(word);
for(const word of ['absolutely','aight','alr','alrightey','anyways','babe','babes','bc','bday','bestie','besties','bigbrain','bless','blessed','bloop','brodie','broski','cmon','come thru','comfy','congrats','convo','cuz','def','defo','dms','dont','dunno','easyy','eyy','famalam','fave','faves','finna','fit','fits','gimme','gonna','goodnight','goodnite','goodmorning','goodnighty','grats','hater','haters','hella','heyyy','heyo','hmu','hype','idc','idk','ily','ily2','imma','imo','ion','iono','irl','issa','itll','jams','jeez','kinda','legit','letsgo','lil','lmaoao','lmk','lolz','luv','luvya','maam','mkay','mmkay','mybad','nah','nahh','nahhh','nahhhh','ngl','nini','nite','nvm','obvi','ofc','omgg','omw','oop','oopsie','outta','pookie','pookiee','prolly','prob','probs','rn','samesies','sayless','srs','srsly','sup','suh','thankyouu','thx','tmmr','tmrw','tryna','tuff','tyty','wassgood','weee','welp','whatcha','whew','wifey','yall','yass','yea','yeah','yeet','yep','yess','yesss','yessir','yikes','yolo','yooo','yuh','yup','yurr','zesty'])SAFE_SLANG_EXTRA.add(word);
for(const word of ['aight','alrighty','anywho','appreciate','awww','ayy','banger','bangerz','bcuz','bday','beast','bestieee','bettt','bigmood','blud','bluddd','bonk','boop','bruhmoment','bub','bubs','buddy','bud','bussin','cya','cyaaa','cheers','chillax','chillin','chillin','chillll','clutch','coo','coolio','cozy','cray','crayy','cringe','cutie','cuties','deets','delulu','doin','dope','downbad','drip','dubs','duh','eee','eek','epic','extra','fam','fave','favs','feels','fire','fitcheck','flop','flopped','frfr','frr','funni','gagged','ganggang','gassin','geez','gg','ggwp','glowup','goated','goodvibes','gorg','gorgeous','gr8','gr8ful','grwm','gucci','hahaha','ahahaha','hahaa','hahah','hahahah','hahahaha','hahaaaa','hehe','heheh','hehehe','hehee','heyyyy','hellooo','hellooo','heya','hiii','hiiii','hype','hyped','icon','iconic','idk','idrc','ikr','ily','ilyyy','imma','innit','ion','iono','jelly','jkjk','jokes','kewl','kewlll','kiki','kinda','king','kween','legit','lessgo','letsgo','litty','lmao','lmfao','lol','lolol','lololol','lols','loveit','luv','mafs','mood','moods','myguy','myguys','mybad','nah','nahh','nahhh','neat','noice','noob','noobie','nooblet','nope','noted','obvi','ofc','omg','omgg','omggg','omw','oop','oops','oof','oofda','outta','period','periodt','pog','pogchamp','poggers','pookie','pookiebear','popoff','proud','queen','real','reall','same','sayless','savage','sheesh','sick','sksksk','slaps','slay','slayyy','smol','smooooth','snatched','squad','suh','sussy','tbh','thatsit','thx','tight','totes','touchgrass','trendy','ty','tysm','vibe','vibes','vibey','vibin','vibing','valid','wassgood','wassup','weeb','welp','wholesome','wifey','win','wins','woo','wooo','wsg','wsp','wyd','wya','yass','yasss','yeet','yikes','yolo','yoo','yooo','yoooo','yuh','yup','yurr','zesty'])SAFE_SLANG_EXTRA.add(word);
function safeLaughter(value){const word=fold(value);if(word==='ueheh')return 'hehe';if(/^(?:ha){2,}h?$/.test(word)||/^a(?:ha){2,}h?$/.test(word)||/^ha{3,}$/.test(word)||/^hah+a+$/.test(word)||/^(?:he){2,}h?$/.test(word)||/^e(?:he){2,}h?$/.test(word)||/^(?:lo){2,}l?$/.test(word))return /^(?:he|ehe)/.test(word)?'hehe':/^(?:lo)/.test(word)?'lol':'haha';return null;}
function repeatedApprovedWord(value,approved){for(const base of approved){if(base.length<2||value.length<=base.length||value.length>Math.min(60,base.length*12)||value.length%base.length)continue;const count=value.length/base.length;if(count>=2&&base.repeat(count)===value)return true;}return false;}
const CONFUSABLES=new Map(Object.entries({
 'а':'a','ɑ':'a','α':'a','в':'b','Ь':'b','β':'b','с':'c','ϲ':'c','С':'c','ԁ':'d','ԛ':'q','е':'e','ё':'e','ε':'e','ҽ':'e','ғ':'f','ց':'g','ɡ':'g','һ':'h','н':'h','і':'i','ї':'i','ı':'i','ι':'i','ј':'j','κ':'k','к':'k','ӏ':'l','ⅼ':'l','м':'m','ո':'n','п':'n','о':'o','ο':'o','օ':'o','р':'p','ρ':'p','զ':'q','г':'r','ѕ':'s','տ':'s','т':'t','τ':'t','υ':'u','ս':'u','ν':'v','ѵ':'v','ԝ':'w','х':'x','χ':'x','у':'y','γ':'y','ᴢ':'z','ž':'z'
}));
const LEET={'0':'o','1':'i','3':'e','4':'a','5':'s','7':'t','8':'b','@':'a','$':'s','!':'i'};
const REVIEW_CONTEXT=/\b(?:kill|die|race|racial|ethnic|slur|hate|nazi|terror|bomb|shoot|threat|harass|go after|hurt them|hurt you)\b/i;
const EMOJI=/[\p{Extended_Pictographic}\p{Regional_Indicator}\u{1F3FB}-\u{1F3FF}]/u;
const EMOTICON=/(?:\^_\^|\bT_T\b|:-?\)|:-?\(|:-?D|:-?P|:-?\/|:-?\||;-?\)|;-?\(|<3|:'\()/i;
const URL_LIKE=/(?:https?:\/\/|www\.)\S+|\b[a-z0-9-]+\.(?:com|net|org|gg|io|co|tv|me|app|dev|xyz|link|live|info|biz)\b/i;
const STRETCHED_RUNS=/(.)\1{2,}/giu;
const EMOJI_COUNT=/(?:\p{Regional_Indicator}{2}|\p{Extended_Pictographic}(?:\uFE0F|\p{Emoji_Modifier}|\u200D\p{Extended_Pictographic}|\u20E3)*)/gu;
const SPOKEN_EMOJI=new Map([['😂','laughing face'],['🤣','rolling laughing face'],['😭','crying face'],['❤️','heart'],['♥️','heart'],['❤','heart'],['🔥','fire'],['✨','sparkles'],['👍','thumbs up'],['👎','thumbs down'],['🥰','smiling face'],['😍','heart eyes'],['😎','cool face'],['💀','skull'],['👑','crown'],['🐱','cat'],['🐶','dog'],['🎉','party popper'],['💜','purple heart'],['💖','sparkling heart'],['🙏','folded hands'],['🫶','heart hands'],['💯','one hundred'],['👋','wave'],['🥹','teary face'],['😹','laughing cat'],['🚀','rocket'],['💎','gem'],['⭐','star'],['🌟','glowing star'],['⚡','lightning'],['🍕','pizza'],['🎮','video game'],['🦋','butterfly']]);

function prepareSpeechText(input,{allowEmoji=true,maxEmoji=4}={}){
 const text=String(input).normalize('NFKC');if(!allowEmoji)return {text,emojiTrimmed:false};let count=0,trimmed=false;
 const spoken=text.replace(EMOJI_COUNT,match=>{count++;if(count<=maxEmoji)return match;trimmed=true;return '';});
 return {text:spoken.replace(/\s{2,}/g,' ').trim(),emojiTrimmed:trimmed};
}
function compressRepeatedLetters(value){return value.replace(STRETCHED_RUNS,'$1');}
function compressForSafety(value){return value.replace(STRETCHED_RUNS,run=>run.slice(0,2));}
function lexicalCandidates(word,source){
 const variants=new Set([word]);
 // Recover normal doubled letters after very long chat elongations, e.g. "helllooo".
 if(/(.)\1{2,}/iu.test(source))for(let i=0;i<word.length;i++)variants.add(word.slice(0,i+1)+word[i]+word.slice(i+1));
 return [...variants];
}
function normalizeStretchedSpeech(text){
 return text.replace(/[\p{L}']+/gu,token=>{
  const laughter=safeLaughter(token);if(laughter)return laughter;
  if(!/(.)\1{2,}/iu.test(token))return token;
  const compact=compressRepeatedLetters(fold(token));
  return lexicalCandidates(compact,token).find(candidate=>WORDS.has(candidate)||isSafeSlang(candidate))||compact;
 });
}

export function prepareUsernameForSpeech(input,{speakEmoji=false,maxEmoji=2,pronunciationGuide='',blockKeywords=[]}={}){
 const raw=String(input||'').normalize('NFKC').replace(/[\u0000-\u001f\u007f-\u009f\u200B-\u200F\u2060\uFEFF\u202A-\u202E\u2066-\u2069]/g,' ').trim().slice(0,120),key=fold(raw).replace(/^@/,'');
 let preferred='';for(const line of String(pronunciationGuide||'').split(/\r?\n/)){const at=line.indexOf('=');if(at<1)continue;if(fold(line.slice(0,at).trim()).replace(/^@/,'')===key){preferred=line.slice(at+1).trim();break;}}
 const source=preferred||raw,limit=Math.max(0,Math.min(4,Number.isInteger(maxEmoji)?maxEmoji:2));let seen=0;
 const withEmoji=source.replace(EMOJI_COUNT,emoji=>{seen++;if(!speakEmoji||seen>limit)return ' ';return ' '+(SPOKEN_EMOJI.get(emoji)||SPOKEN_EMOJI.get(emoji.replace(/\uFE0F/g,''))||' ')+' ';});
 const spoken=withEmoji.replace(/@/g,' ').replace(/[_.\-]+/g,' ').replace(/[^\p{L}\p{N}'\s]/gu,' ').replace(/\s+/g,' ').trim().slice(0,48);
 if(!spoken)return 'viewer';
 const compact=compressForSafety(fold(spoken)).replace(/[^\p{L}\p{N}]+/gu,' ').trim(),tokens=compact.split(/\s+/).filter(Boolean);
 for(let i=0;i<tokens.length;i++){
  if(BLOCKED.has(tokens[i]))return 'viewer';
  let joined='';for(let j=i;j<Math.min(tokens.length,i+6);j++){joined+=tokens[j];if(BLOCKED.has(joined))return 'viewer';}
 }
 const custom=(Array.isArray(blockKeywords)?blockKeywords:[]).slice(0,100).map(value=>compressForSafety(fold(value).replace(/[^\p{L}\p{N}]+/gu,' ').trim())).filter(Boolean);
 if(custom.some(phrase=>(' '+compact+' ').includes(' '+phrase+' ')))return 'viewer';
 return spoken;
}

function fold(input){
 return String(input).normalize('NFKC').replace(/[’‘‛`´]/g,"'").replace(/[\u200B-\u200F\u2060\uFEFF]/g,'').replace(/æ/gi,m=>m==='æ'?'ae':'AE').replace(/œ/gi,m=>m==='œ'?'oe':'OE').replace(/ß/g,'ss').replace(/[\u0300-\u036f]/g,'').replace(/[\u0400-\u052f\u0370-\u03ff]/g,c=>CONFUSABLES.get(c)||c).toLowerCase();
}
export function safeSharedVocabularyCandidate(value){
 const word=fold(String(value||'').trim());
 if(!/^[a-z]{2,24}$/.test(word)||WORDS.has(word)||isSafeSlang(word))return null;
 // Keep one-time AI approvals from globally learning profanity or slur compounds.
 if([...BLOCKED].some(blocked=>word.includes(blocked)))return null;
 return word;
}
function lexical(input,options={}){
 const settings=options&&typeof options==='object'?options:{},trustedUser=settings.trustedUser===true,allowEmoji=settings.allowEmoji!==false,allowOtherLanguages=settings.allowOtherLanguages===true,allowSlang=settings.allowSlang!==false,strictness=trustedUser?'relaxed':['strict','balanced','relaxed'].includes(settings.strictness)?settings.strictness:'balanced';
 const raw=String(input).normalize('NFKC'),prepared=prepareSpeechText(raw,{allowEmoji,maxEmoji:4}),original=prepared.text,hasEmoji=EMOJI.test(original)||EMOTICON.test(original);if(hasEmoji&&!allowEmoji)return {ok:false,category:'emoji_not_allowed'};
 if(settings.skipLinks===true&&URL_LIKE.test(original))return {ok:false,category:'links_not_allowed'};
 const normalized=fold(original).replace(EMOTICON,' ').replace(/([a-z])[0134578@$!](?=[a-z])/g,(_,a,d)=>a+LEET[d]);
 const compacted=compressRepeatedLetters(normalized),safetyText=compressForSafety(normalized),collapsedSafety=compressRepeatedLetters(normalized),custom=(Array.isArray(settings.blockKeywords)?settings.blockKeywords:[]).slice(0,100).map(v=>compressForSafety(fold(v).replace(/[^\p{L}\p{N}]+/gu,' ').trim())).filter(Boolean),normalizedForPhrase=safetyText.replace(/[^\p{L}\p{N}]+/gu,' ').trim();
 for(const phrase of custom)if((' '+normalizedForPhrase+' ').includes(' '+phrase+' '))return {ok:false,category:'custom_keyword',word:phrase};
 const approved=(Array.isArray(settings.allowWords)?settings.allowWords:[]).slice(0,100).map(value=>fold(value).trim()),approvedHandles=new Set(approved.filter(value=>/^@[\p{L}\p{N}_]{1,30}$/u.test(value)).map(value=>value.slice(1))),allowedWords=new Set(approved.filter(value=>!value.startsWith('@')).flatMap(value=>value.match(/[\p{L}\p{N}]+/gu)||[])),sharedWords=new Set((Array.isArray(settings.sharedVocabulary)?settings.sharedVocabulary:[]).slice(0,5000).map(value=>fold(String(value)))),mentionedWords=new Set();
 for(const match of normalized.matchAll(/(?<![\p{L}\p{N}_])@([\p{L}\p{N}_]{1,30})/gu))if(approvedHandles.has(match[1]))for(const word of match[1].match(/[\p{L}\p{N}]+/gu)||[])mentionedWords.add(word);
 const foreignTokens=(normalized.match(/[\p{L}]+/gu)||[]).filter(word=>/[^a-z]/u.test(word)),nonEnglish=foreignTokens.length>0;if(nonEnglish&&!allowOtherLanguages&&foreignTokens.some(word=>!allowedWords.has(word)&&!mentionedWords.has(word)))return {ok:false,category:'non_english_alphabet'};
 const tokens=(compacted.match(/[a-z]+(?:'[a-z]+)*/g)||[]).map(w=>w.replace(/'{2,}/g,"'"));
 const safetyTokens=(safetyText.match(/[a-z]+(?:'[a-z]+)*/g)||[]).map(w=>w.replace(/'{2,}/g,"'")),collapsedSafetyTokens=(collapsedSafety.match(/[a-z]+(?:'[a-z]+)*/g)||[]).map(w=>w.replace(/'{2,}/g,"'"));
  if(!tokens.length){if(nonEnglish&&(allowOtherLanguages||foreignTokens.every(word=>allowedWords.has(word)||mentionedWords.has(word)))||allowEmoji&&hasEmoji)return {ok:true,text:normalizeStretchedSpeech(original.replace(/[\u0000-\u001f\u007f-\u009f\u200B-\u200F\u2060\uFEFF]/g,' ').replace(/\s+/g,' ').trim()),emojiTrimmed:prepared.emojiTrimmed};return {ok:false,category:'no_english_words'};}
 let unknownWord=null;
 for(const group of [safetyTokens,collapsedSafetyTokens])for(let i=0;i<group.length;i++){
  const word=group[i].replace(/^'+|'+$/g,'');if(!word)continue;
  if(BLOCKED.has(word))return {ok:false,category:'blocked_word',word};
  let combined='';for(let j=i;j<Math.min(group.length,i+8);j++){combined+=group[j].replaceAll("'",'');if(combined.length>18)break;if(BLOCKED.has(combined))return {ok:false,category:'blocked_obfuscation',word:combined};}
 }
 const sourceTokens=(normalized.match(/[a-z]+(?:'[a-z]+)*/g)||[]).map(w=>w.replace(/'{2,}/g,"'"));
 for(let i=0;i<tokens.length;i++){const clean=tokens[i].replace(/^'+|'+$/g,'');if(!clean)continue;const source=sourceTokens[i]||clean,known=lexicalCandidates(clean,source).some(candidate=>{const laughter=safeLaughter(candidate);return WORDS.has(candidate)||allowedWords.has(candidate)||sharedWords.has(candidate)||mentionedWords.has(candidate)||repeatedApprovedWord(candidate,allowedWords)||allowSlang&&(isSafeSlang(candidate)||Boolean(laughter))||Boolean(laughter&&allowedWords.has(laughter));});if(!known&&!unknownWord)unknownWord=clean;}
 if(unknownWord&&settings.aiEnabled===true)return {ok:false,category:'not_in_english_dictionary',word:unknownWord,needsAiReview:true};
 if(unknownWord&&strictness!=='relaxed')return {ok:false,category:'not_in_english_dictionary',word:unknownWord};
 const cleaned=normalizeStretchedSpeech(original.replace(/[\u0000-\u001f\u007f-\u009f\u200B-\u200F\u2060\uFEFF]/g,' ').replace(/\s+/g,' ').trim());
 if(!cleaned)return {ok:false,category:'no_english_words'};
 return {ok:true,text:cleaned,needsAiReview:!trustedUser&&REVIEW_CONTEXT.test(cleaned),emojiTrimmed:prepared.emojiTrimmed};
}

export function moderateEnglishText(text,options={}){
 if(typeof text!=='string'||!text.trim())return {decision:'block',category:'empty_message'};
 if(text.length>Math.min(280,Number.isFinite(options.maxSpeechLength)?options.maxSpeechLength:280))return {decision:'block',category:'message_too_long'};
 const v=lexical(text,options);if(!v.ok)return {decision:'block',category:v.needsAiReview?'ai_review_needed':v.category,detectedWord:v.word||null,...(v.needsAiReview?{needsAiReview:true,text:normalizeStretchedSpeech(prepareSpeechText(text,{allowEmoji:options.allowEmoji!==false,maxEmoji:4}).text.replace(/[\u0000-\u001f\u007f-\u009f\u200B-\u200F\u2060\uFEFF]/g,' ').replace(/\s+/g,' ').trim())}: {})};
 return {decision:'allow',category:options.trustedUser?'trusted_user_soft_checks_skipped':v.emojiTrimmed?'emoji_count_capped':v.needsAiReview?(options.aiEnabled?'ai_review_needed':'review_required'):'dictionary_match',text:v.text,needsAiReview:v.needsAiReview};
}

export function ttsAiModelAllowed(model,config){
 if(!model||model==='nebula-d2'||model==='nebula-d2-lite')return false;
 const models=Array.isArray(config?.models)?config.models:config?.availableModels;
 if(Array.isArray(models))return models.some(m=>m.id===model&&m.available===true);
 return false;
}

export const TTS_WORDLIST_VERSION='SCOWL-US-rel-2026.02.25+community-slang-3';

// Exhaustive exploration of a one-roster pool's uberblock slots: kills (the page cache survives), power cuts (each copy
// in flight lost, landed or torn), optionally slots hidden from one open and write or flush faults.
//   clang++ -O2 -std=c++17 -DN=3 explore.cc -o explore3;  STAGE=9 H=0 F=0 MAX=40000000 ./explore3
// A copy is (cache value, set of what the medium may hold, dirty). Contents and trees are renamed canonically, slots
// below the lowest gen any pick stops at are dropped, so the state space is finite and the search ends.
// DEAD=2: with two devices of OUT gone, not one.
// NOLEV: an open claims at once, with no level first (run with UNDER=3).
// RULE 2: the same, asked only where two contents or more could have been acknowledged; 3: as 1, but a final a quorum holds stands.
// RULE 5: those of one tree that are no final count together always; a final gives way in a tie alone.
// START 1: from a commit's final on device 2 and the next open's claim of its gen on device 1, both cut; NOC: no commit after.
// DO: an open may declare the devices absent from it dead: it writes also where the gen it takes leans on them.
// RULE 1: a final beside a claim, a level or a reservation of its gen was never acknowledged, and those of one tree count together (ex).
// STAGE bits: 1 claim in two flushed rounds, 2 final too, 4 reservation in two rounds with a flush of its own between,
// 8 reservation's first two copies before the data barrier and its other two after it, flushed with the final.
// 16 a final in two flushed rounds behind a device that failed or is absent, 32 every final of a commit tried again so.
// 64 a reservation device by device, each half flushed, when a device's slot of its gen would not settle with its first
// half torn (or the device is absent, so unread); 128 a commit tried again leaves a half its barrier confirmed alone.
// 512 an open's level and claim go first to the devices whose slot of that gen holds another content, then to those whose
// slot may count for any, then to the rest (1024: the holders only, the rest in index order);
// 2048 not the level, 4096 not the claim; 8192: the rest from the last device to the first.
// 256 a copy that holds the bytes is in the first round only when every copy does.
// LAP: devices whose slots a lap of the ring left torn in the copies LAPM; REWRITE: writing a copy its own bytes can tear
// it; DROP: a flush that failed has the page cache dropped; SAMEHALF 2: the half kept as sync.c keeps it (res_half).
// UNDER: gens kept below the lowest a pick stops at: a slot of two contents can read as the other once a level tore a
// copy, and the pick falls to the gen below.
// UNIQ: every open's level and claim are contents of their own, also of one tree.
// DEAD 1: a state is stuck too when one device of OUT, gone for good, leaves the others with no open that answers, read-only
// ones too (sync_pick_canonical with one unknown vote). STAGE 16384: with two or more devices holding another content, the
// slots that may hide first and the holders after them. 32768: a final in two flushed rounds until a quorum has confirmed it.
// LEVEL: 0 as before (index order, no leading flush), 1 as it lands (flush; torn, lacking, holding).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>
#include <string>
#include <map>
#include <unordered_map>
#include <functional>
using namespace std;
#ifndef N
#define N 3
#endif
#define W 6
#define Q (N/2+1)
#define MC 16
enum {BL=0,TN=1};                    // blank, torn; 2.. contents
enum {KF=1,KC,KL,KR};
enum Pc {BOUND,LEVEL_,CLAIM,RUN,RES,BAR,FIN,FAILED};
struct Copy{uint8_t c; uint8_t dirty; uint16_t m;};
struct St{ uint8_t pc,dev,k,g,cont,tree,rcont,ftree; uint8_t pubg,pubt; uint16_t dmg; uint8_t flt,abs,re,mb; uint8_t hf[N]; uint8_t ord[N]; uint8_t kind[MC],gen[MC],tr[MC]; Copy x[N][W][4]; };
static int STAGE=0,LEVEL=1,H=0,F=0,RETRY=1,COARSE=0,OPENSYNC=0,SAMEHALF=0,A=0,LAP=0,LAPM=15,REWRITE=0,DROP=0,BAD=-1,OUT=-1,UNDER=1,UNIQ=0,RULE=0,NOLEV=0,DO=0,START=0,NOC=0; static long hidopens=0,hiddiff=0,opens_=0; static long MAXS=40000000;
static const int NONE=255;
static bool mayf(const St&s,int d){ return s.flt<F&&(BAD>>d&1); } // BAD: the devices whose writes and flushes may fail

static Copy fresh(int d,int i){ return (LAP>>d&1)&&(LAPM>>i&1)?Copy{TN,0,1u<<TN}:Copy{BL,0,1}; }
static bool certain(const Copy&c){return c.m==(1u<<c.c);}
static void put(Copy&c,int v){ if(certain(c)&&c.c==v&&!REWRITE) return; c.c=v; c.m|=(1u<<v)|(1u<<TN); c.dirty=1; }
static void flush(St&s,int d){ for(int w=0;w<W;w++)for(int i=0;i<4;i++){Copy&c=s.x[d][w][i]; if(c.dirty){c.m=1u<<c.c;c.dirty=0;}} }
static void flushfail(St&s,int d){ for(int w=0;w<W;w++)for(int i=0;i<4;i++) s.x[d][w][i].dirty=0; }
static int content(St&s,int kind,int g,int t){ if(kind!=KR&&!(UNIQ&&(kind==KC||kind==KL))) for(int i=2;i<MC;i++) if(s.kind[i]==kind&&s.gen[i]==g&&s.tr[i]==t) return i;
  for(int i=2;i<MC;i++) if(!s.kind[i]){s.kind[i]=kind;s.gen[i]=g;s.tr[i]=t;return i;} fprintf(stderr,"contents full\n");exit(3);}
static int newtree(St&s){ bool u[MC]={0}; for(int i=2;i<MC;i++) if(s.kind[i])u[s.tr[i]]=1; if(s.pubt!=NONE)u[s.pubt]=1; if(s.tree!=NONE)u[s.tree]=1; if(s.ftree!=NONE)u[s.ftree]=1;
  for(int t=0;t<MC;t++) if(!u[t]){s.dmg&=~(1u<<t);return t;} fprintf(stderr,"trees full\n");exit(3);}

static void canon(St&s){ // rename contents and trees by first appearance
  uint8_t map_[MC]; memset(map_,NONE,MC); map_[0]=0;map_[1]=1; int nx=2; auto see=[&](int v){ if(v!=NONE&&map_[v]==NONE) map_[v]=nx++; };
  for(int w=0;w<W;w++)for(int d=0;d<N;d++)for(int i=0;i<4;i++) see(s.x[d][w][i].c);
  see(s.cont);see(s.rcont);
  for(int kd=1;kd<=4;kd++)for(int w=0;w<W;w++)for(int d=0;d<N;d++)for(int i=0;i<4;i++){ int m=s.x[d][w][i].m>>2; for(int v=2;m;v++,m>>=1) if((m&1)&&s.kind[v]==kd) see(v); }
  uint8_t kd[MC]={0},gn[MC]={0},tr[MC]={0}; int inv[MC]; for(int v=0;v<MC;v++) inv[v]=-1; for(int v=2;v<MC;v++) if(map_[v]!=NONE) inv[map_[v]]=v;
  uint8_t tm[MC]; memset(tm,NONE,MC); int nt=0; auto st=[&](int t)->int{ if(t==NONE)return NONE; if(tm[t]==NONE)tm[t]=nt++; return tm[t]; };
  s.pubt=(s.pubg==NONE&&s.pc==BOUND)?NONE:s.pubt; uint16_t od=s.dmg; s.pubt=st(s.pubt); s.tree=st(s.tree); s.ftree=st(s.ftree);
  for(int v=2;v<nx;v++){ kd[v]=s.kind[inv[v]]; gn[v]=s.gen[inv[v]]; tr[v]=st(s.tr[inv[v]]); }
  s.dmg=0; for(int t=0;t<MC;t++) if(tm[t]!=NONE&&(od>>t&1)) s.dmg|=1u<<tm[t];
  for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++){ Copy&c=s.x[d][w][i]; c.c=map_[c.c]; int m=c.m,q=0; for(int v=0;m;v++,m>>=1) if(m&1) q|=1u<<map_[v]; c.m=q; }
  if(s.cont!=NONE)s.cont=map_[s.cont]; if(s.rcont!=NONE)s.rcont=map_[s.rcont];
  memcpy(s.kind,kd,MC);memcpy(s.gen,gn,MC);memcpy(s.tr,tr,MC); }
static void trim(St&s,int b){ if(b<=0) return; for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++) s.x[d][w][i]= w+b<W? s.x[d][w+b][i] : fresh(d,i);
  for(int v=2;v<MC;v++) if(s.kind[v]){ if(s.gen[v]<b) s.kind[v]=s.gen[v]=s.tr[v]=0; else s.gen[v]-=b; } if(s.pubg!=NONE) s.pubg = s.pubg<b?NONE:s.pubg-b; if(s.g!=NONE) s.g = s.g<b?NONE:s.g-b; }

static int newest(const St&s,int d){ for(int w=W-1;w>=0;w--)for(int i=0;i<4;i++) if(s.x[d][w][i].c>1) return w; return -1; }
static int genread(const St&s,int d,int g,int&v){ int wo=0;bool uns=false,f=false; for(int i=0;i<4;i++){int x=s.x[d][g][i].c; if(x>1){if(!f)v=x;f=true;} else if(x==BL)wo++; else uns=true;} return f?1:(uns&&wo<2)?-1:0; }
static void ruled(const St&s,int*cnt){ if(RULE!=1&&RULE!=3&&RULE!=5) return; bool nf=false; for(int v=2;v<MC;v++) nf|=cnt[v]&&s.kind[v]!=KF; if(!nf) return;
  if(RULE!=5) for(int v=2;v<MC;v++) if(s.kind[v]==KF&&!(RULE==3&&cnt[v]>=Q)) cnt[v]=0; for(int v=2;v<MC;v++) if(cnt[v]&&s.kind[v]!=KF) for(int w=v+1;w<MC;w++) if(cnt[w]&&s.kind[w]!=KF&&s.tr[w]==s.tr[v]){cnt[v]+=cnt[w];cnt[w]=0;} }
static int tie(const St&s,const int*cnt,int add,int&c){ if(RULE!=2&&RULE!=5) return 2; int t=-1,f=0; for(int v=2;v<MC;v++) if(cnt[v]&&cnt[v]+add>=Q&&s.kind[v]!=KF){ if(t<0){t=s.tr[v];f=v;} else if(s.tr[v]!=t) return 2; } if(t<0) return 2; c=f; return 1; }
struct Pick{bool ok;int auth,tg,c;const char*why;};
static Pick pick(const St&s,uint32_t hid,int ab=0){ int nw[N],mx=-1,unk=__builtin_popcount(ab); for(int d=0;d<N;d++){nw[d]=ab>>d&1?-1:newest(s,d); if(nw[d]>mx)mx=nw[d];}
  auto reach=[&](int q){ for(int g=mx;g>=0;g--){int k=0;for(int d=0;d<N;d++)k+=nw[d]>=g; if(k>=q)return g;} return -1; };
  int cnt[MC],hc; auto count=[&](int g){ memset(cnt,0,sizeof cnt); hc=0; for(int d=0;d<N;d++){ if(ab>>d&1) continue; int v=0,r=(hid>>(d*W+g)&1)&&nw[d]!=g?-1:genread(s,d,g,v); if(r<0)hc++; if(r==1)cnt[v]++; } ruled(s,cnt); };
  int vqg=reach(Q); Pick p{false,vqg,vqg,0,""}; if(vqg<0&&!(DO&&unk)){p.why="noquorum";p.tg=0;return p;}
  if(unk) for(int g=reach(Q-unk);g>vqg&&g>=mx-1;g--){ count(g); bool po=hc+unk>=Q; for(int v=2;v<MC;v++) po|=cnt[v]&&cnt[v]+hc+unk>=Q; if(po){p.why="above, read-only";return p;} }
  if(mx>vqg+1){p.why="past";return p;}
  for(int g=vqg;;g--){ if(g<0){p.why="UNDER";p.tg=0;return p;} p.tg=g; count(g);
    int np=0,c=0; for(int v=2;v<MC;v++) if(cnt[v]&&cnt[v]+hc+unk>=Q){np++;c=v;}
    if(np>1) np=tie(s,cnt,hc+unk,c); if(np>1){p.why="two";return p;} if(hc+unk>=Q){p.why="unseen";return p;}
    if(N!=Q&&hc+unk>N-Q) for(int v=2;v<MC;v++) if(cnt[v]&&cnt[v]+hc+unk>=Q&&cnt[v]+unk<Q){p.why="unsure";return p;}
    if(np==1){p.ok=true;p.c=c;return p;} } }
// the pick of an open that answers, read-only or for a device declared dead: it may lean on the unknown votes (Phase 2, 3)
static Pick pickdead(const St&s,int ab){ int nw[N],mx=-1,unk=__builtin_popcount(ab); for(int d=0;d<N;d++){nw[d]=ab>>d&1?-1:newest(s,d); if(nw[d]>mx)mx=nw[d];}
  auto reach=[&](int q){ for(int g=mx;g>=0;g--){int k=0;for(int d=0;d<N;d++)k+=nw[d]>=g; if(k>=q)return g;} return -1; };
  int cnt[MC],hc; auto count=[&](int g){ memset(cnt,0,sizeof cnt); hc=0; for(int d=0;d<N;d++){ if(ab>>d&1) continue; int v=0,r=genread(s,d,g,v); if(r<0)hc++; if(r==1)cnt[v]++; } ruled(s,cnt); };
  int vqg=reach(Q),auth=vqg; Pick p{false,vqg,vqg,0,""}; if(vqg<0&&!DO){p.why="noquorum";p.tg=0;return p;}
  for(int g=reach(Q-unk);g>vqg&&g>=mx-1;g--){ count(g); bool po=hc+unk>=Q; for(int v=2;v<MC;v++) po|=cnt[v]&&cnt[v]+hc+unk>=Q; if(po){auth=g;break;} }
  p.auth=auth; if(mx>auth+1){p.why="past";return p;}
  for(int g=auth;;g--){ if(g<0){p.why="UNDER";p.tg=0;return p;} p.tg=g; count(g);
    int np=0,c=0; for(int v=2;v<MC;v++) if(cnt[v]&&cnt[v]+hc+unk>=Q){np++;c=v;}
    if(np>1) np=tie(s,cnt,hc+unk,c); if(np>1){p.why="two";return p;} if(hc+unk>=Q){p.why="unseen";return p;}
    if(N!=Q&&hc+unk>N-Q) for(int v=2;v<MC;v++) if(cnt[v]&&cnt[v]+hc+unk>=Q&&cnt[v]+unk<Q){p.why="unsure";return p;}
    if(!np&&g>vqg){p.why="none above";return p;}
    if(np==1){p.ok=true;p.c=c;return p;} } }
// what an open may meet: slots hidden from it, devices absent (at most A, a quorum present)
struct Ch{uint32_t h;int a;};
static const vector<Ch>& choices(){ static vector<Ch> c; if(!c.empty())return c; vector<uint32_t> hs{0}; if(H>=1) for(int a=0;a<N*W;a++){ hs.push_back(1u<<a); if(H>=2) for(int b=0;b<a;b++) hs.push_back(1u<<a|1u<<b);}
  for(int a=0;a<1<<N;a++) if(!(a&~OUT)&&__builtin_popcount(a)<=A&&__builtin_popcount(a)<=N-Q) for(uint32_t h:hs) c.push_back({h,a}); return c; }

static string nm(const St&s,int v){ if(v==BL)return "."; if(v==TN)return "T"; char b[16]; snprintf(b,16,"%c%d%s",".FCLR"[s.kind[v]],s.tr[v],""); if(s.kind[v]==KR){snprintf(b,16,"R%d#%d",s.tr[v],v);} return b; }
static string dump(const St&s){ static const char*pn[]={"dead","level","claim","run","res","barrier","final","failed"}; string o=pn[s.pc]; char b[64]; if(s.pc!=BOUND&&s.pc!=RUN){snprintf(b,64," d%d k%d",s.dev,s.k);o+=b;} if(s.pubg!=NONE){snprintf(b,64," pub %d:t%d",s.pubg,s.pubt);o+=b;} snprintf(b,64," dmg %x",s.dmg);o+=b;
  for(int d=0;d<N;d++){ o+="\n     "; int nw=0; for(int w=0;w<W;w++)for(int i=0;i<4;i++) if(s.x[d][w][i].m!=1)nw=w; for(int w=0;w<=nw;w++){ o+=" ["; for(int i=0;i<4;i++){const Copy&c=s.x[d][w][i]; o+=nm(s,c.c); if(!certain(c)){o+="{";for(int v=0;v<MC;v++)if((c.m>>v&1)&&v!=c.c)o+=nm(s,v)+" ";o+=c.dirty?"}":"!}";} if(i<3)o+=" ";} o+="]"; } } return o; }

typedef function<void(St&,const char*)> CB;
static void dead(St s,CB&cb,const char*a){ s.pc=BOUND;s.dev=s.k=0;s.abs=0;s.re=0;s.mb=0;memset(s.hf,0,N);memset(s.ord,0,N);s.g=s.cont=s.tree=s.rcont=s.ftree=NONE; cb(s,a); }
static void outcomes(const St&s0,int devs,const function<void(St&)>&out){
  St s=s0; vector<Copy*> u; for(int d=0;d<N;d++) if(devs>>d&1) for(int w=0;w<W;w++)for(int i=0;i<4;i++) if(!certain(s.x[d][w][i])) u.push_back(&s.x[d][w][i]);
  if(COARSE){ vector<pair<int,int>> sl; for(int d=0;d<N;d++) if(devs>>d&1) for(int w=0;w<W;w++){ bool a_=false; for(int i=0;i<4;i++)a_|=!certain(s.x[d][w][i]); if(a_)sl.push_back({d,w}); }
    function<void(size_t)> rc=[&](size_t j){ if(j==sl.size()){out(s);return;} Copy o[4]; Copy*x=s.x[sl[j].first][sl[j].second]; memcpy(o,x,sizeof o); for(int f=0;f<3;f++){ for(int i=0;i<4;i++) if(!certain(o[i])){ int v=TN; if(f==0){v=-1;for(int q=0;q<MC;q++)if((o[i].m>>q&1)&&q!=TN&&q!=o[i].c){v=q;break;} if(v<0)v=o[i].c;} else if(f==1)v=o[i].c; x[i]=Copy{(uint8_t)v,0,(uint16_t)(1u<<v)}; } rc(j+1); } memcpy(x,o,sizeof o); }; rc(0); return; }
  function<void(size_t)> rec=[&](size_t j){ if(j==u.size()){out(s);return;} Copy o=*u[j]; for(int v=0;v<MC;v++) if(o.m>>v&1){ *u[j]=Copy{(uint8_t)v,0,(uint16_t)(1u<<v)}; rec(j+1);} *u[j]=o; }; rec(0); }

static void cut(const St&s0,CB&cb,const char*a){ outcomes(s0,(1<<N)-1,[&](St&t){ dead(t,cb,a); }); } // every outcome of the copies in flight
static void lostflush(St&s,int d,const function<void(St&)>&out){ flushfail(s,d); if(DROP) outcomes(s,1<<d,out); else out(s); }

typedef function<void(St&,bool)> KD; // continue with (state, confirmed)
static int ranks(const St&s,int d,int g,int v){ // first round's copies: torn, lacking, holding (or by index, lacking first)
  int in=0,n=0; if(SAMEHALF==1) for(int i=0;i<4&&n<2;i++) if(!certain(s.x[d][g][i])){in|=1<<i;n++;} /* what this session wrote there and could not flush */
  for(int r=0;r<3;r++)for(int i=0;i<4&&n<2;i++){ if(r==2&&n&&(STAGE&256)) break; int x=s.x[d][g][i].c; int k= x==v?2 : (LEVEL&&x==TN)?0 : 1; if(k==r&&!(in>>i&1)){in|=1<<i;n++;} } return in; }
static void round_(St s,int d,int g,int v,int in,bool fl,CB&cb,KD next,int d2g=-1,int d2v=0,int d2in=0){ // write the copies `in` (after those of d2), flush
  St b=s; for(int pass=0;pass<2;pass++){ int gg=pass?g:d2g,vv=pass?v:d2v,ii=pass?in:d2in; for(int i=0;i<4;i++) if(ii>>i&1){ put(s.x[d][gg][i],vv); dead(s,cb,"killed after a copy's write"); } }
  if(fl){ cut(s,cb,"POWER CUT before the flush ended"); St t=s; flush(t,d); next(t,true); } else next(s,true);
  if(mayf(b,d)){ b.flt++; int all=in|(d2in<<4); for(int sub=0;sub<256;sub++){ if(sub&~all) continue; St t=b; for(int i=0;i<4;i++) if(sub>>(4+i)&1) put(t.x[d][d2g][i],d2v); for(int i=0;i<4;i++) if(sub>>i&1) put(t.x[d][g][i],v);
      if(sub!=all){ St q=t; if(fl) flush(q,d); next(q,false); } if(fl) lostflush(t,d,[&](St&q){ next(q,false); }); } } }
static int resin(const St&s,int d){ return SAMEHALF==2&&s.hf[d]?s.hf[d]:ranks(s,d,s.pubg+1,s.rcont); }
static bool hides(const St&s){ for(int d=0;d<N;d++){ if(s.abs>>d&1) return true; int in=s.hf[d]?s.hf[d]:resin(s,d); for(int i=0;i<4;i++) if(!(in>>i&1)&&s.x[d][s.pubg+1][i].c==TN) return true; } return false; }
static void order_(St&s){ int n=0; memset(s.ord,0,N); int cl[N]; for(int d=0;d<N;d++){ int v=0; bool other=false; for(int i=0;i<4;i++){int x=s.x[d][s.g][i].c; other|=x>1&&x!=s.cont;}
    cl[d]= !(STAGE&(512|1024))||(s.abs>>d&1)||((STAGE&2048)&&s.pc==LEVEL_)||((STAGE&4096)&&s.pc==CLAIM)?2 : other?0 : (STAGE&512)&&genread(s,d,s.g,v)<0?1 : 2; }
  if(STAGE&16384){ int r=0; for(int d=0;d<N;d++) r+=cl[d]==0; if(r>1) for(int d=0;d<N;d++) cl[d]= cl[d]==0?1:cl[d]==1?0:2; }
  for(int c=0;c<3;c++)for(int e=0;e<N;e++){ int d=(STAGE&8192)&&c==2?N-1-e:e; if(cl[d]==c) s.ord[n++]=d; } }
static void step(const St&s,CB&cb){
  auto devdone=[&](Pc pc){ return [&,pc](St&t,bool ok){ t.pc=pc; t.dev=s.dev+1; t.k=s.k+(ok?1:0); cb(t,ok?"device done":"device FAILED"); }; };
  const bool open_=s.pc==LEVEL_||s.pc==CLAIM; int d=s.dev; if(open_&&d<N) d=s.ord[d];
  if(s.dev<N&&(s.abs>>d&1)&&(open_||s.pc==RES||s.pc==BAR||s.pc==FIN)){ St t=s; t.dev=s.dev+1; cb(t,"device absent"); return; }
  switch(s.pc){
  case BOUND:{ bool unc=false; for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++) unc|=!certain(s.x[d][w][i]);
    if(OPENSYNC&&unc){ cut(s,cb,"the open flushes, drops the cache (or a POWER CUT)"); break; } if(F&&unc) cut(s,cb,"POWER CUT while down");
    for(const Ch&ch:choices()){ uint32_t h=ch.h; if(h){ bool use=true; for(int a=0;a<N*W;a++) if(h>>a&1){ int dd=a/W,g=a%W,v; if(newest(s,dd)==g||genread(s,dd,g,v)==-1||(ch.a>>dd&1)) use=false; int mx=0; for(int e=0;e<N;e++) if(newest(s,e)>mx)mx=newest(s,e); if(g>mx)use=false; } if(!use) continue; }
      Pick p=pick(s,h,ch.a); if(!p.ok&&DO&&ch.a&&!h&&!strcmp(p.why,"above, read-only")) p=pickdead(s,ch.a); if(!p.ok) continue; opens_++; if(h){hidopens++; Pick z=pick(s,0); hiddiff+=!z.ok||z.auth!=p.auth||z.tg!=p.tg||z.c!=p.c;} St t=s; t.abs=ch.a; int tr=s.tr[p.c]; t.pc=LEVEL_; t.dev=0;t.k=0; t.g=p.auth; t.tree=tr; if(NOLEV){ t.pc=CLAIM; if(++t.g>=W) continue; t.cont=content(t,KC,t.g,tr); } else t.cont= p.tg==p.auth?p.c:content(t,KL,p.auth,tr); order_(t); cb(t,ch.a?"open, a device absent":h?"open, slots hidden":"open"); } break; }
  case LEVEL_:{ if(s.dev==N){ if(s.k<Q){dead(s,cb,"level refused");break;} St t=s; t.pc=CLAIM;t.dev=0;t.k=0;t.g=s.g+1;if(t.g>=W){fprintf(stderr,"window\n");exit(3);} t.cont=content(t,KC,t.g,s.tree); order_(t); cb(t,"claim"); break; }
    KD fin=devdone(LEVEL_); auto rounds=[&](St a){ int in=ranks(a,d,s.g,s.cont); round_(a,d,s.g,s.cont,in,true,cb,[&,in](St&b,bool ok){ if(!ok){fin(b,false);return;} round_(b,d,s.g,s.cont,15&~in,true,cb,fin); }); };
    if(LEVEL==1){ cut(s,cb,"POWER CUT in the leading flush"); St t=s; flush(t,d); rounds(t); if(mayf(s,d)){ St q=s; q.flt++; fin(q,false); q=s; q.flt++; lostflush(q,d,[&](St&z){ fin(z,false); });} } else rounds(s); break; }
  case CLAIM:{ if(s.dev==N){ if(s.k<Q){dead(s,cb,"claim refused");break;} St t=s; t.pubg=s.g;t.pubt=s.tree; t.dmg=(uint16_t)~(1u<<s.tree); t.pc=RUN;t.dev=t.k=0;t.g=t.cont=t.tree=NONE; memset(t.ord,0,N); cb(t,"claim acknowledged"); break; }
    KD fin=devdone(CLAIM); if(STAGE&1){ int in=ranks(s,d,s.g,s.cont); round_(s,d,s.g,s.cont,in,true,cb,[&,in](St&b,bool ok){ if(!ok){fin(b,false);return;} round_(b,d,s.g,s.cont,15&~in,true,cb,fin); }); } else round_(s,d,s.g,s.cont,15,true,cb,fin); break; }
  case RUN: case FAILED:{ dead(s,cb,"closed or killed"); if(NOC) break; St t=s; if(s.pc==RUN){ t.rcont=content(t,KR,s.pubg+1,s.pubt); t.mb=0; memset(t.hf,0,N); } else if(SAMEHALF!=2) memset(t.hf,0,N); else if(!RETRY) break; t.ftree=NONE; t.ftree=newtree(t); t.pc=RES; t.dev=t.k=0; t.re=(STAGE&32)&&s.pc==FAILED; cb(t,s.pc==RUN?"commit":"commit again"); break; }
  case RES:{ int g=s.pubg+1; auto fail=[&](const char*a){ St t=s; t.pc=FAILED;t.dev=t.k=0;t.ftree=NONE; cb(t,a); };
    if(d==N){ if(s.k<Q){fail("reservation refused");break;} St t=s;t.pc=BAR;t.dev=t.k=0;cb(t,"reservation written");break; }
    KD fin=devdone(RES); int in=resin(s,d); const bool seq=(STAGE&64)&&hides(s);
    if((STAGE&128)&&(s.mb>>d&1)){ St t=s; fin(t,true); break; }
    if(STAGE&8){ St b=s; b.hf[d]=in; if(seq) round_(b,d,g,s.rcont,in,true,cb,[&](St&q,bool ok){ fin(q,ok); if(!ok){ St t=q; t.pc=FAILED;t.dev=t.k=0;t.ftree=NONE; cb(t,"reservation stopped at a failed flush"); } }); else round_(b,d,g,s.rcont,in,false,cb,fin); break; }
    if(STAGE&4) round_(s,d,g,s.rcont,in,true,cb,[&,in](St&b,bool ok){ if(!ok){fin(b,false);return;} round_(b,d,g,s.rcont,15&~in,false,cb,fin); });
    else round_(s,d,g,s.rcont,(STAGE&8)?in:15,false,cb,fin); break; }
  case BAR:{ if(d==N){ St t=s;t.pc=FIN;t.dev=t.k=0;cb(t,"barrier done");break; } cut(s,cb,"POWER CUT in the barrier"); dead(s,cb,"killed in the barrier"); St t=s; flush(t,d); t.dev=d+1; if(s.hf[d]) t.mb|=1<<d; cb(t,"flushed"); if(mayf(s,d)){ t=s; t.flt++; lostflush(t,d,[&](St&q){ q.pc=FAILED;q.dev=q.k=0;q.ftree=NONE; cb(q,"barrier FAILED"); }); } break; }
  case FIN:{ int g=s.pubg+2; if(d==N){ if(s.k<Q){ St t=s; t.pc=FAILED;t.dev=t.k=0;t.ftree=NONE; cb(t,"final refused"); break; } St t=s; t.pubg=g;t.pubt=s.ftree; t.dmg=(uint16_t)~(1u<<s.ftree); t.pc=RUN; t.dev=t.k=0; t.re=0; t.mb=0; memset(t.hf,0,N); t.rcont=t.ftree=NONE; cb(t,"final acknowledged"); break; }
    St a=s; int v=content(a,KF,g,s.ftree); KD fin=devdone(FIN); int r2=0; if((STAGE&8)&&SAMEHALF==2){ if(s.hf[d]) r2=15&~s.hf[d]; } else if(STAGE&8) for(int i=0;i<4;i++){ const Copy&c=s.x[d][s.pubg+1][i]; if(!(certain(c)&&c.c==s.rcont)) r2|=1<<i; }
    if((STAGE&2)||((STAGE&16)&&s.k<s.dev)||((STAGE&32768)&&s.k<Q)||s.re){ int in=ranks(a,d,g,v); round_(a,d,g,v,in,true,cb,[&,in](St&b,bool ok){ if(!ok){fin(b,false);return;} round_(b,d,g,v,15&~in,true,cb,fin); },s.pubg+1,s.rcont,r2); }
    else round_(a,d,g,v,15,true,cb,fin,s.pubg+1,s.rcont,r2); break; }
  } }
static void settle(St&s){ // drop what no later pick reads; nothing while a copy is not settled on its medium (a cut may bring a lower gen back)
  if(s.pc==RUN) trim(s,s.pubg); else if(!NOLEV&&s.pc==CLAIM&&s.dev==0&&s.k==0) trim(s,s.g-1); /* levelled: a quorum holds it on the medium; a later pick below it answers UNDER */ else if(s.pc==BOUND){ bool all=true; for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++) all&=certain(s.x[d][w][i]);
    if(all){ int b=W; for(const Ch&ch:choices()){ Pick p=pick(s,ch.h,ch.a); if(!strcmp(p.why,"above, read-only")){ if(DO&&!ch.h) p=pickdead(s,ch.a); else p.tg=0; } if(p.tg<b)b=p.tg; } trim(s,b-UNDER); } } canon(s); }
struct Hs{uint64_t a,b; bool operator==(const Hs&o)const{return a==o.a&&b==o.b;}};
// FAST: 8 bytes a state and no traces
struct Tab{ vector<uint64_t> t; size_t n=0,mask=0; Tab(){t.assign(1<<20,0);mask=t.size()-1;} bool add(uint64_t h){ if(!h)h=1; if(n*10>t.size()*7){ vector<uint64_t> o; o.swap(t); t.assign(o.size()*2,0); mask=t.size()-1; for(uint64_t x:o) if(x){size_t i=(x*0x9e3779b97f4a7c15ull>>20)&mask; while(t[i])i=(i+1)&mask; t[i]=x;} } size_t i=(h*0x9e3779b97f4a7c15ull>>20)&mask; while(t[i]){ if(t[i]==h)return false; i=(i+1)&mask; } t[i]=h; n++; return true; } };
struct HH{size_t operator()(const Hs&h)const{return h.a;}};
static Hs hash_(const St&s){ const uint8_t*p=(const uint8_t*)&s; uint64_t a=0x9e3779b97f4a7c15ull,b=0xc2b2ae3d27d4eb4full; for(size_t i=0;i+8<=sizeof s;i+=8){uint64_t x;memcpy(&x,p+i,8); a=(a^x)*0xff51afd7ed558ccdull; a^=a>>32; b=(b+x)*0x9fb21c651e98df25ull; b^=b>>29;} for(size_t i=sizeof s/8*8;i<sizeof s;i++){a=(a^p[i])*0x100000001b3ull;b=(b+p[i])*0xff51afd7ed558ccdull;} return {a^(a>>31),b^(b>>33)}; }
int main(){ auto e=[](const char*n,int d){const char*v=getenv(n);return v?atoi(v):d;}; STAGE=e("STAGE",0);LEVEL=e("LEVEL",1);H=e("H",0);F=e("F",0);RETRY=e("RETRY",1);COARSE=e("COARSE",0);OPENSYNC=e("OPENSYNC",0);SAMEHALF=e("SAMEHALF",0);A=e("A",0); BAD=e("BAD",-1); OUT=e("OUT",-1); LAP=e("LAP",0); LAPM=e("LAPM",15); REWRITE=e("REWRITE",0); DROP=e("DROP",0); UNDER=e("UNDER",1); UNIQ=e("UNIQ",0); RULE=e("RULE",0); NOLEV=e("NOLEV",0); DO=e("DO",0); START=e("START",0); NOC=e("NOC",0); const int DEAD=e("DEAD",0); /* the devices a session may be without */ if(getenv("MAX"))MAXS=atol(getenv("MAX")); int show=e("SHOW",1);
  unordered_map<Hs,uint32_t,HH> seen; vector<uint32_t> par; vector<const char*> act; vector<St> q0,q1; vector<uint32_t> i0,i1; // breadth first by layers
  vector<Hs> hs; map<string,long> bad; map<string,int> shown; long picks=0,under=0; bool capped=false; const bool fast=e("FAST",0); Tab tab; size_t total=0;
  St z; memset(&z,0,sizeof z); for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++)z.x[d][w][i]=w?fresh(d,i):Copy{BL,0,1};
  z.pc=RUN; z.kind[2]=KF; z.pubg=0;z.pubt=0; z.g=z.cont=z.tree=z.rcont=z.ftree=NONE; z.dmg=(uint16_t)~1u; for(int d=0;d<N;d++)for(int i=0;i<4;i++)z.x[d][0][i]=Copy{2,0,4};
  auto trace=[&](uint32_t id){ vector<uint32_t> ch; for(uint32_t i=id;;i=par[i]){ch.push_back(i); if(i==0)break;} St s=z; settle(s); printf("   0 start %s\n",dump(s).c_str());
    for(int j=(int)ch.size()-2;j>=0;j--){ St nx; bool ok=false; const char*an=""; CB cb=[&](St&t,const char*a){ if(ok)return; St u=t; settle(u); if(hash_(u)==hs[ch[j]]){ok=true;nx=u;an=a;} }; step(s,cb); s=nx; printf("  %2d %s: %s\n",(int)ch.size()-1-j,an,dump(s).c_str()); } };
  auto add=[&](St&t,const char*a,uint32_t from){ (void)a; settle(t); Hs h=hash_(t); uint32_t id=0; if(fast){ if(capped||!tab.add(h.a^(h.b<<1|h.b>>63)))return; if((long)++total>=MAXS)capped=true; q1.push_back(t); i1.push_back(0); } else { if(seen.count(h))return; if((long)hs.size()>=MAXS){capped=true;return;} id=hs.size(); total++; seen[h]=id; hs.push_back(h); par.push_back(from); q1.push_back(t); i1.push_back(id); }
    if(t.pc==BOUND){ picks++; for(const Ch&ch:choices()){ uint32_t hi=ch.h; Pick p=pick(t,hi,ch.a); string v; if(OPENSYNC){ bool u=false; for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++) u|=!certain(t.x[d][w][i]); if(u) break; } if(!p.ok){ if((!hi&&!ch.a)||!strcmp(p.why,"UNDER")) v=string("stuck-")+p.why; } else { int tr=t.tr[p.c]; if(t.dmg>>tr&1) v="damaged"; if(t.pubg!=NONE&&(p.auth<t.pubg||p.tg<t.pubg||(p.tg==t.pubg&&tr!=t.pubt))) v+="lost"; }
        if(v.empty())continue; if(hi)v="hidden-"+v; if(ch.a)v="absent-"+v; bad[v]++; if(!fast&&shown[v]++<show){ printf("== %s (state %u)\n",v.c_str(),id); trace(id);} break; }
      if(DEAD){ bool u=false; for(int d=0;d<N;d++)for(int w=0;w<W;w++)for(int i=0;i<4;i++) u|=!certain(t.x[d][w][i]); if(!u) for(int d=1;d<1<<N;d++) if(!(d&~OUT)&&__builtin_popcount(d)<=DEAD&&(DEAD==1||__builtin_popcount(d)==DEAD)){ Pick p=pickdead(t,d); string v; if(!p.ok){ if(!strcmp(p.why,"UNDER")) under++; else v=string("dead-stuck-")+p.why; } else { int tr=t.tr[p.c]; if(t.dmg>>tr&1) v="dead-damaged"; if(t.pubg!=NONE&&(p.auth<t.pubg||p.tg<t.pubg||(p.tg==t.pubg&&tr!=t.pubt))) v+="dead-lost"; }
        if(v.empty())continue; bad[v]++; if(!fast&&shown[v]++<show){ printf("== %s, devices %#x gone (state %u)\n",v.c_str(),d,id); trace(id);} } } } };
  if(START){ z.kind[3]=KR;z.gen[3]=1;z.tr[3]=0; z.kind[4]=KF;z.gen[4]=2;z.tr[4]=1;z.dmg&=~2u; z.kind[5]=KC;z.gen[5]=2;z.tr[5]=0; for(int i=0;i<4;i++){ for(int d=0;d<N;d++) z.x[d][1][i]=Copy{3,0,8}; z.x[2][2][i]=Copy{4,0,16}; z.x[1][2][i]=Copy{5,0,32}; } z.pc=BOUND; }
  St s0=z; add(s0,"",0); long layers=0; while(!q1.empty()){ q0.swap(q1);i0.swap(i1);vector<St>().swap(q1);i1.clear(); layers++; for(size_t i=0;i<q0.size();i++){ uint32_t from=i0[i]; CB cb=[&](St&t,const char*a){ add(t,a,from); }; step(q0[i],cb); } if(getenv("PROG"))fprintf(stderr,"layer %ld states %zu frontier %zu\n",layers,total,q1.size()); if(capped)break; }
  printf("RULE %d NOLEV %d DO %d START %d NOC %d ",RULE,NOLEV,DO,START,NOC); printf("N %d STAGE %d LEVEL %d H %d F %d OPENSYNC %d COARSE %d SAMEHALF %d A %d BAD %d OUT %d LAP %d LAPM %d REWRITE %d DROP %d: states %zu dead-disk states %ld layers %ld %s:",N,STAGE,LEVEL,H,F,OPENSYNC,COARSE,SAMEHALF,A,BAD,OUT,LAP,LAPM,REWRITE,DROP,total,picks,layers,capped?"CAPPED":"complete"); if(H)printf(" [opens %ld, %ld with slots hidden, %ld of them took something else]",opens_,hidopens,hiddiff); for(auto&b:bad)printf(" %s=%ld",b.first.c_str(),b.second); if(under)printf(" [below the window, not judged: %ld]",under); puts(bad.empty()?" none":""); return 0; }

// Which rule settles two contents of one gen: a pool of one roster, a slot written whole or not at all, a crash after any
// device's write. Each open may be without up to A devices (any), one device's writes may fail while it reads (SK), and an
// open whose gen leans on the absent ones writes only with DO (a dead open; else it is read-only and changes nothing).
// After every crash: each set of up to GONE devices gone for good must leave an open that answers (stuck), and the content
// it mounts is the acknowledged one or newer (lost) with a tree nothing freed (damaged).
// OUT: the devices that may ever be absent, fail or go (what the pool tolerates is one such set for the whole history).
// RULE 0 none; 1 a final beside a content that is none is out; 2 the same, asked only when two could have been acknowledged,
// and of those one tree is one content; 3 as 1, but a final a quorum holds stands; 4 every open writes under a number above
// all it reads, of the contents of a gen only the highest number counts, and equal ones (neither acknowledged) go to the lowest tree.
// 5 those that are no final and name one tree count together always, and of two that could have been acknowledged the final is out.
//   clang++ -O2 -std=c++17 -DN=5 rules.cc -o rules5; RULE=2 DO=1 A=2 GONE=2 COMMITS=1 ./rules5
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>
#include <string>
#include <map>
#include <unordered_map>
using namespace std;
#ifndef N
#define N 5
#endif
#ifndef W
#define W 6
#endif
#define Q (N/2+1)
enum {NO=0,KF=1,KC,KL,KR};
struct C{uint8_t k,t,e;};                       // kind, tree, number
struct St{ C x[N][W]; uint8_t pubg,pubt,alive,opens,commits; };
static int RULE,DO,A,GONE,SK,OPENS,COMMITS,ORDER,OUT; static long MAXS;
static bool same(const C&a,const C&b){ return a.k==b.k&&a.t==b.t&&a.e==b.e; }
static int newest(const St&s,int d){ for(int g=W-1;g>=0;g--) if(s.x[d][g].k) return g; return -1; }
struct P{bool ok,lean;int auth,tg;C c;const char*why;};
// the contents of gen g the devices read hold: the ones that could have been acknowledged; 0, 1 (c) or 2
static int at(const St&s,int ab,int g,C&c){ int unk=__builtin_popcount(ab); C h[N];int n=0,cnt[N]; for(int d=0;d<N;d++){ if(ab>>d&1||!s.x[d][g].k) continue; int i=0; while(i<n&&!same(h[i],s.x[d][g])) i++; if(i==n){h[n]=s.x[d][g];cnt[n++]=0;} cnt[i]++; }
  if(RULE==1||RULE==3){ // one tree, one content; a final beside another out
    bool nf=false; for(int i=0;i<n;i++) nf|=h[i].k!=KF; for(int i=0;i<n;i++) if(nf&&h[i].k==KF&&!(RULE==3&&cnt[i]>=Q)) cnt[i]=-99;
    for(int i=0;i<n;i++) for(int j=i+1;j<n;j++) if(cnt[i]>0&&cnt[j]>0&&h[i].k!=KF&&h[j].k!=KF&&h[i].t==h[j].t){cnt[i]+=cnt[j];cnt[j]=-99;} }
  if(RULE==4){ int m=0; for(int i=0;i<n;i++) if(h[i].e>m) m=h[i].e; int b=-1; for(int i=0;i<n;i++) if(h[i].e==m&&(b<0||h[i].t<h[b].t||(h[i].t==h[b].t&&h[i].k<h[b].k))) b=i;
    if(b<0) return 0; int k=0; for(int i=0;i<n;i++) if(h[i].t==h[b].t) k+=cnt[i]; if(k+unk<Q) return 0; c=h[b]; return 1; }
  if(RULE==5){ int most[N]; for(int i=0;i<n;i++) most[i]=cnt[i]; for(int i=0;i<n;i++) for(int j=i+1;j<n;j++) if(cnt[i]>0&&cnt[j]>0&&h[i].k!=KF&&h[j].k!=KF&&h[i].t==h[j].t){ cnt[i]+=cnt[j]; cnt[j]=-99; if(most[j]>most[i]){ most[i]=most[j]; h[i]=h[j]; } } }
  int np=0; for(int i=0;i<n;i++) if(cnt[i]>0&&cnt[i]+unk>=Q){ if(!np) c=h[i]; np++; }
  if(np>1&&(RULE==2||RULE==5)){ int b=-1; for(int i=0;i<n;i++) if(cnt[i]+unk>=Q&&h[i].k!=KF){ if(b<0) b=i; else if(h[i].t!=h[b].t) return 2; } if(b<0) return 2; c=h[b]; return 1; }
  return np>1?2:np; }
static P pick(const St&s,int ab){ int unk=__builtin_popcount(ab),nw[N],mx=-1; for(int d=0;d<N;d++){ nw[d]=ab>>d&1?-2:newest(s,d); if(nw[d]>mx)mx=nw[d]; }
  auto reach=[&](int q){ for(int g=mx;g>=0;g--){int k=0;for(int d=0;d<N;d++)k+=nw[d]>=g; if(k>=q)return g;} return -1; };
  int vqg=reach(Q),auth=vqg; P p{false,false,vqg,vqg,{0,0,0},""}; if(N-unk<Q||vqg<0){p.why="noquorum";return p;}
  if(unk) for(int g=reach(Q-unk);g>vqg&&g>=mx-1;g--){ C c{}; if(at(s,ab,g,c)){auth=g;break;} }
  p.auth=auth; p.lean=auth>vqg; if(mx>auth+1){p.why="past";return p;}
  for(int g=auth;g>=0;g--){ C c{}; int n=at(s,ab,g,c); p.tg=g; if(n==2){p.why="two";return p;} if(n==1){p.ok=true;p.c=c;return p;} if(g>vqg){p.why="none above";return p;} }
  p.why="nothing"; return p; }
static uint64_t key(const St&s){ const uint8_t*b=(const uint8_t*)&s; uint64_t h=0x9e3779b97f4a7c15ull; for(size_t i=0;i<sizeof s;i++){h^=b[i];h*=0x100000001b3ull;h^=h>>29;} return h; }
static void canon(St&s){ uint8_t m[256]; memset(m,255,256); int n=0; auto f=[&](uint8_t&t){ if(m[t]==255)m[t]=n++; }; uint8_t al=0; for(int g=0;g<W;g++)for(int d=0;d<N;d++) if(s.x[d][g].k){ f(s.x[d][g].t);} f(s.pubt); for(int t=0;t<8;t++) if((s.alive>>t&1)&&m[t]!=255) al|=1u<<m[t]; for(int g=0;g<W;g++)for(int d=0;d<N;d++) if(s.x[d][g].k) s.x[d][g].t=m[s.x[d][g].t]; s.pubt=m[s.pubt]; s.alive=al;
  if(RULE==4){ bool u[256]={0}; for(int g=0;g<W;g++)for(int d=0;d<N;d++) if(s.x[d][g].k)u[s.x[d][g].e]=1; uint8_t r[256];int k=0; for(int i=0;i<256;i++) if(u[i]) r[i]=k++; for(int g=0;g<W;g++)for(int d=0;d<N;d++) if(s.x[d][g].k)s.x[d][g].e=r[s.x[d][g].e]; } }
int main(){ auto e=[](const char*n,int d){const char*v=getenv(n);return v?atoi(v):d;}; RULE=e("RULE",0);DO=e("DO",0);A=e("A",0);GONE=e("GONE",2);SK=e("SK",0);OPENS=e("OPENS",9);COMMITS=e("COMMITS",1);ORDER=e("ORDER",1);OUT=e("OUT",(1<<N)-1);MAXS=e("MAX",20000000); int show=e("SHOW",1);
  unordered_map<uint64_t,uint32_t> seen; vector<St> q; vector<uint32_t> par; vector<string> act; map<string,long> bad; map<string,int> shown; bool capped=false;
  const char*kn=".FCLR"; auto dump=[&](const St&s){ string o; for(int d=0;d<N;d++){ o+=" |"; for(int g=0;g<W;g++){ const C&c=s.x[d][g]; o+= " "; o+=kn[c.k]; if(c.k){ o+=char('0'+c.t); if(RULE==4){o+='#';o+=to_string(c.e);} } } } return o+"  ack g"+to_string(s.pubg)+" tree "+to_string(s.pubt); };
  auto add=[&](St s,uint32_t from,const string&a){ canon(s); uint64_t k=key(s); if(seen.count(k)) return; if((long)q.size()>=MAXS){capped=true;return;} uint32_t id=q.size(); seen[k]=id; q.push_back(s); par.push_back(from); act.push_back(show?a:string());
    for(int ab=0;ab<1<<N;ab++) if(!(ab&~OUT)&&__builtin_popcount(ab)<=GONE&&newest(s,0)<W-1){ bool top=false; for(int d=0;d<N;d++) top|=newest(s,d)>=W-1; if(top) break; P p=pick(s,ab); string v; if(!p.ok) v=string("stuck-")+p.why; else { if(!(s.alive>>p.c.t&1)) v="damaged"; if(p.auth<s.pubg||p.tg<s.pubg||(p.tg==s.pubg&&p.c.t!=s.pubt)) v+="lost"; }
      if(v.empty()) continue; bad[v]++; if(shown[v]++<show){ printf("== %s with devices %#x gone\n",v.c_str(),ab); vector<uint32_t> ch; for(uint32_t i=id;;i=par[i]){ch.push_back(i); if(i==0)break;} for(int j=ch.size()-1;j>=0;j--) printf("  %s\n   %s\n",act[ch[j]].c_str(),dump(q[ch[j]]).c_str()); } break; } };
  St z; memset(&z,0,sizeof z); for(int d=0;d<N;d++) z.x[d][0]=C{KF,0,1}; z.alive=1; z.pubg=0; add(z,0,"start");
  // a session: from s (closed) with an open, or the first one (idle at the acknowledged final)
  auto run=[&](St s,uint32_t id,int ab,int sk,int e0,string a){ // the session idle at pubg: a commit, cut after each write
    if(s.commits>=COMMITS||s.pubg+2>=W) return; s.commits++; int g=s.pubg; uint8_t nt=0; { bool u[256]={0}; for(int d=0;d<N;d++)for(int k=0;k<W;k++) if(s.x[d][k].k)u[s.x[d][k].t]=1; u[s.pubt]=1; while(u[nt])nt++; } if(nt>7) return; s.alive|=1u<<nt;
    int w=0; for(int d=0;d<N;d++){ if((ab|sk)>>d&1) continue; s.x[d][g+1]=C{KR,s.pubt,(uint8_t)e0}; w++; add(s,id,a+" commit: reservation on "+to_string(d)+", cut"); } if(w<Q) return;
    w=0; for(int d=0;d<N;d++){ if((ab|sk)>>d&1) continue; s.x[d][g+2]=C{KF,nt,(uint8_t)e0}; w++; if(w==Q){ s.alive=1u<<nt; s.pubg=g+2; s.pubt=nt; } add(s,id,a+" commit: final on "+to_string(d)+", cut"); } };
  for(int sk=0;sk<1<<N;sk++) if(!(sk&~OUT)&&__builtin_popcount(sk)<=SK) run(z,0,0,sk,1,"first session"+(sk?" (device mask "+to_string(sk)+" fails)":string()));
  for(uint32_t id=0;id<q.size()&&!capped;id++){ St s=q[id]; if(s.opens>=OPENS) continue;
    for(int ab=0;ab<1<<N;ab++) if(!(ab&~OUT)&&__builtin_popcount(ab)<=A){ P p=pick(s,ab); if(!p.ok||(p.lean&&!DO)||p.auth+1>=W) continue;
      for(int sk=0;sk<1<<N;sk++) if(!(sk&~OUT)&&__builtin_popcount(sk)<=SK&&!(sk&ab)){ St t=s; t.opens= OPENS<9?s.opens+1:0; int en=1; for(int d=0;d<N;d++) if(!(ab>>d&1)) for(int g=0;g<W;g++) if(s.x[d][g].k&&s.x[d][g].e>=en) en=s.x[d][g].e+1; if(RULE!=4) en=1; if(en>250) continue;
        string a=string(p.lean?"dead open":"open")+" without "+to_string(ab)+(sk?", mask "+to_string(sk)+" fails":string())+", takes g"+to_string(p.auth)+" "+kn[p.c.k]+to_string(p.c.t)+";";
        C lv= p.tg==p.auth?p.c:C{KL,p.c.t,1}; lv.e=en; C cl{KC,p.c.t,(uint8_t)en};
        auto phase=[&](int g,C c,const char*what)->int{ int w=0; vector<int> o; for(int r=0;r<2;r++)for(int d=0;d<N;d++){ if((ab|sk)>>d&1) continue; bool riv=t.x[d][g].k&&!same(t.x[d][g],c); if((r==0)==(ORDER&&riv)) o.push_back(d); if(!ORDER&&r==0) {} } for(int d:o){ bool ch=!same(t.x[d][g],c); t.x[d][g]=c; w++; if(what[0]=='c'&&w==Q){ t.pubg=g;t.pubt=c.t;t.alive=1u<<c.t; } if(ch) add(t,id,a+" "+what+" on "+to_string(d)+", cut"); } return w; };
        if(phase(p.auth,lv,"level")<Q) continue; if(phase(p.auth+1,cl,"claim")<Q) continue; run(t,id,ab,sk,en,a+" claimed;"); } } }
  printf("OUT %#x ",OUT); printf("RULE %d N %d DO %d A %d SK %d COMMITS %d OPENS %d ORDER %d W %d: states %zu %s:",RULE,N,DO,A,SK,COMMITS,OPENS,ORDER,W,q.size(),capped?"CAPPED":"complete"); for(auto&b:bad)printf(" %s=%ld",b.first.c_str(),b.second); puts(bad.empty()?" none":""); }

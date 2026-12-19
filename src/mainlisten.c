/*
   3APA3A simplest proxy server
   (c) 2002-2026 by Vladimir Dubrovin <vlad@3proxy.org>

   please read License Agreement

*/

/* Listening sockets, shared by the services of a configuration on one
   address and taken over by those of the next one on a reload, and the
   clients of the old services going by the new rules.
   Part of proxymain.c, which includes it. */

/* The listening socket. A UDP one also receives the datagrams of new
   clients, so it is their client socket too. 0, or the code to exit with. */
#ifndef STDMAIN
/* A listening socket, shared by the services of a configuration on the
   same address, port, network namespace and device, all accepting on it.
   It outlives the services that opened it when, on a reload, services of
   the new configuration on the same address with the same bind-time
   options take it over. The old services stop accepting once their
   configuration is no longer in force; whoever lets go of the socket last
   closes it. A UDP service's socket is the way its sessions answer too:
   the old sessions go on answering through it, the new services reading
   what comes, the sessions found by client address whichever service made
   them. */
struct listener {
	struct listener *next;
	SOCKET sock;
	int isudp;
	/* a service connecting back (-r) has no socket to share, but its
	   clients find the newest service through a listener all the same:
	   one without a socket, for the place it connects to */
	char *cbdest;
	PROXYSOCKADDRTYPE sa;
	char *netns, *device;
	struct sockoptset opts;
	int maxseg;
	uint64_t undev, unino;	/* its file, for a Unix socket on a path */
	int optversion;		/* the configuration whose options are set */
	/* the services accepting on it, linked by lisnext */
	struct srvparam *owners;
	int users;		/* the services holding it: those accepting,
				   and those which did until their last client
				   is gone, whose clients look up the newest
				   service through it after a reload */
	/* held while the first of its services opens the socket, binding
	   which may take long: the others then use what it opened */
	_3proxy_mutex_t open_mutex;
	/* its clients, whichever of its services, old or new, they came to:
	   those connected now, those accepted and those done with */
	_3proxy_atomic_u64 clients, accepted, processed;
	/* the traffic of its clients as logged: from the server (%I) and
	   from the client (%O) */
	_3proxy_atomic_u64 trafin, trafout;
	/* requests logged for its clients, by result class and duration */
	_3proxy_atomic_u64 requests[SRVRESULTS];
	_3proxy_atomic_u64 request_count, request_msecs;
	/* a UDP service's sessions on a reload, for the newest service on the
	   listener to adopt */
	struct udpsession *udphand;
};

static struct listener *listeners = NULL;
_3proxy_mutex_t listener_mutex;

/* Initializes and destroys the listener's atomic counters. Native atomic
   builds do nothing here; the mutex fallback used by Watcom and other
   compilers without 64-bit atomics initializes its mutexes here. */
static void listenerstats_init(struct listener *l){
	int i;

	_3PROXY_ATOMIC_INIT(&l->clients);
	_3PROXY_ATOMIC_INIT(&l->accepted);
	_3PROXY_ATOMIC_INIT(&l->processed);
	_3PROXY_ATOMIC_INIT(&l->trafin);
	_3PROXY_ATOMIC_INIT(&l->trafout);
	for(i = 0; i < SRVRESULTS; i++) _3PROXY_ATOMIC_INIT(&l->requests[i]);
	_3PROXY_ATOMIC_INIT(&l->request_count);
	_3PROXY_ATOMIC_INIT(&l->request_msecs);
}

static void listenerstats_destroy(struct listener *l){
	int i;

	_3PROXY_ATOMIC_DESTROY(&l->clients);
	_3PROXY_ATOMIC_DESTROY(&l->accepted);
	_3PROXY_ATOMIC_DESTROY(&l->processed);
	_3PROXY_ATOMIC_DESTROY(&l->trafin);
	_3PROXY_ATOMIC_DESTROY(&l->trafout);
	for(i = 0; i < SRVRESULTS; i++) _3PROXY_ATOMIC_DESTROY(&l->requests[i]);
	_3PROXY_ATOMIC_DESTROY(&l->request_count);
	_3PROXY_ATOMIC_DESTROY(&l->request_msecs);
}

/* A client of srv comes (1) or goes (-1). */
static void listenercount(struct srvparam *srv, int delta){
 struct listener *l = srv->listener;

 if(!l) return;
 if(delta > 0) {
	_3PROXY_ATOMIC_ADD(&l->clients, 1);
	_3PROXY_ATOMIC_ADD(&l->accepted, 1);
 }
 else {
	_3PROXY_ATOMIC_SUB(&l->clients, 1);
	_3PROXY_ATOMIC_ADD(&l->processed, 1);
 }
}

/* The traffic of a client, about to be cleared once logged, counted for
   its listener. */
void listenertraffic(struct clientparam *param){
 struct listener *l = param->srv->listener;

 if(!l) return;
 _3PROXY_ATOMIC_ADD(&l->trafin, param->statssrv64);
 _3PROXY_ATOMIC_ADD(&l->trafout, param->statscli64);
}

static int requestresult(int res){
 if(!res) return SRVRES_OK;
 if(res >= 1 && res <= 10) return SRVRES_DENIED;
 if(res >= 11 && res <= 19) return SRVRES_CONNECT;
 if(res >= 30 && res <= 79) return SRVRES_PARENT;
 if(res >= 90 && res <= 99) return SRVRES_ABORTED;
 if(res == 100) return SRVRES_RESOLVE;
 return SRVRES_FAILED;
}

static uint64_t requestmsecs(struct clientparam *param){
 int64_t m = 0;

 if(!param->time_start) return 0;
#ifdef _WIN32
 {
	struct timeb tb;

	ftime(&tb);
	m = ((int64_t)tb.time - param->time_start) * 1000 + tb.millitm - param->msec_start;
 }
#else
 {
	struct timeval tv;

	gettimeofday(&tv, NULL);
	m = ((int64_t)tv.tv_sec - param->time_start) * 1000 + tv.tv_usec / 1000 - param->msec_start;
 }
#endif
 return m > 0? (uint64_t)m : 0;
}

/* A request of a client has ended: count it on the listener before the
   log function's clearstat() resets the connection's statistics. */
void listenerrequest(struct clientparam *param, int res){
 struct listener *l;

 if(!param || !param->srv || !(l = param->srv->listener)) return;
 res = requestresult(res);
 _3PROXY_ATOMIC_ADD(&l->requests[res], 1);
 _3PROXY_ATOMIC_ADD(&l->request_count, 1);
 _3PROXY_ATOMIC_ADD(&l->request_msecs, requestmsecs(param));
}

/* Snapshot of every listener which has a service, for the metrics page:
   taken under listener_mutex so the listener and service cannot go away
   while copied, then formatted without holding any lock. */
struct listenerstat *listenerstat_snapshot(size_t *count){
 struct listener *l;
 struct srvparam *o;
 struct listenerstat *out;
 size_t n = 0, i = 0;

 _3proxy_mutex_lock(&listener_mutex);
 for(l = listeners; l; l = l->next) if(l->owners) n++;
 if(!(out = n? malloc(n * sizeof(*out)) : NULL)){
	_3proxy_mutex_unlock(&listener_mutex);
	if(count) *count = 0;
	return NULL;
 }
 for(l = listeners; l && i < n; l = l->next){
	const unsigned char *name;

	o = l->owners;
	if(!o) continue;
	memset(&out[i], 0, sizeof(out[i]));
	out[i].sa = l->sa;
	out[i].isudp = l->isudp;
	out[i].service = o->service;
	out[i].maxchild = o->maxchild;
	out[i].start_time = o->time_start;
	name = (o->config && o->config->stringtable && o->service >= 0 &&
		o->service < MAX_SERVICE)? o->config->stringtable[SERVICES + o->service] : NULL;
	if(name && *name){
		strncpy(out[i].service_name, (char *)name, sizeof(out[i].service_name) - 1);
		out[i].service_name[sizeof(out[i].service_name) - 1] = 0;
	}
	else strcpy(out[i].service_name, "unknown");
	out[i].clients = _3PROXY_ATOMIC_LOAD(&l->clients);
	out[i].accepted = _3PROXY_ATOMIC_LOAD(&l->accepted);
	out[i].processed = _3PROXY_ATOMIC_LOAD(&l->processed);
	out[i].trafin = _3PROXY_ATOMIC_LOAD(&l->trafin);
	out[i].trafout = _3PROXY_ATOMIC_LOAD(&l->trafout);
	{
		size_t k;
		struct listenerstat *st = &out[i];

		for(k = 0; k < SRVRESULTS; k++) st->requests[k] = _3PROXY_ATOMIC_LOAD(&l->requests[k]);
		st->request_count = _3PROXY_ATOMIC_LOAD(&l->request_count);
		st->request_msecs = _3PROXY_ATOMIC_LOAD(&l->request_msecs);
	}
	i++;
 }
 _3proxy_mutex_unlock(&listener_mutex);
 if(count) *count = i;
 return out;
}

void listenerstat_free(struct listenerstat *stats){
 free(stats);
}

/* The counters of a running service's listener, for the admin pages; the
   listener lasts as long as the service. NULL if it has none. */
_3proxy_atomic_u64 *listenerclients(struct srvparam *srv){
 return srv->listener? &srv->listener->clients : NULL;
}

_3proxy_atomic_u64 *listenerprocessed(struct srvparam *srv){
 return srv->listener? &srv->listener->processed : NULL;
}

_3proxy_atomic_u64 *listenertrafin(struct srvparam *srv){
 return srv->listener? &srv->listener->trafin : NULL;
}

_3proxy_atomic_u64 *listenertrafout(struct srvparam *srv){
 return srv->listener? &srv->listener->trafout : NULL;
}

static void listenerstop(struct srvparam *srv);
#ifndef NOUDPMAIN
static void udpendall(struct udpsession *list, int res);
#endif
static void takeopts(struct listener *l, struct srvparam *srv);
static void listenerrelease(struct srvparam *srv);
#endif

#ifdef WITH_UN
/* A Unix socket bound to a path: its file is noted, as a service of a
   newer configuration may bind the same path anew before this socket is
   closed, when the file is the other's, which closing must not remove. */
static void unbound(PROXYSOCKADDRTYPE *sa, uint64_t *dev, uint64_t *ino){
 struct stat st;

 if(*SAFAMILY(sa) == AF_UNIX && *SAADDR(sa) && !stat((char *)SAADDR(sa), &st)){
	*dev = (uint64_t)st.st_dev;
	*ino = (uint64_t)st.st_ino;
 }
}

static void ununlink(PROXYSOCKADDRTYPE *sa, uint64_t dev, uint64_t ino){
 struct stat st;

 if(*SAFAMILY(sa) == AF_UNIX && *SAADDR(sa) && !stat((char *)SAADDR(sa), &st) &&
    (uint64_t)st.st_dev == dev && (uint64_t)st.st_ino == ino)
	unlink((char *)SAADDR(sa));
}
#endif

/* The listening socket of the service: its listener's, opened by the first
   of the listener's services to get here. */
static int srvlisten(struct srvstart *s){
#ifndef STDMAIN
 struct srvparam *srv = &s->srv;
 struct clientparam *defparam = &s->defparam;
 struct listener *l = srv->listener;
 SOCKET sock;
 unsigned char buf[256];
 int res, taken;

 if(l){
	_3proxy_mutex_lock(&l->open_mutex);
	_3proxy_mutex_lock(&listener_mutex);
	sock = l->sock;
	_3proxy_mutex_unlock(&listener_mutex);
	if(sock == INVALID_SOCKET){
		if(!(res = srvopen(s))){
			_3proxy_mutex_lock(&listener_mutex);
			l->sock = srv->srvsock;
			l->optversion = srv->version;
			l->undev = srv->undev;
			l->unino = srv->unino;
			_3proxy_mutex_unlock(&listener_mutex);
		}
		else if(srv->srvsock != INVALID_SOCKET){
			so._closesocket(so.state, srv->srvsock);
			srv->srvsock = INVALID_SOCKET;
		}
		_3proxy_mutex_unlock(&l->open_mutex);
		return res;
	}
	/* listening already: taken over from a service of the configuration
	   before, its options to be set, or opened by another service of
	   this one; only the backlog may be new */
	taken = l->optversion != srv->version;
	if(taken) takeopts(l, srv);
	_3proxy_mutex_unlock(&l->open_mutex);
	srv->srvsock = sock;
#ifndef NOUDPMAIN
	if(s->isudp) defparam->clisock = sock;
	else
#endif
	if(srv->so._listen (srv->so.state, sock, srv->backlog?srv->backlog : 1+(srv->maxchild>>3))==-1) {
		srv->srvsock = INVALID_SOCKET;
		sprintf((char *)buf, "listen(): %s", strerror(errno));
		if(!srv->silent)dolog(defparam, buf);
		return -4;
	}
	if(!srv->silent){
		sprintf((char *)buf, "Accepting connections, %s [%"PRIu64"/%"PRIu64"]", taken? "taken over" : "shared",
			(uint64_t)getpid(), (uint64_t)pthread_self());
		dolog(defparam, buf);
	}
	srv->fds.fd = sock;
	srv->fds.events = POLLIN;
	return 0;
 }
#endif
 return srvopen(s);
}

/* Opens, binds and listens on the service's socket. */
static int srvopen(struct srvstart *s){
 struct srvparam *srv = &s->srv;
 struct clientparam *defparam = &s->defparam;
 SOCKET sock = INVALID_SOCKET;
 unsigned sleeptime;
 unsigned char buf[256];
#ifdef _WIN32
 unsigned long ul = 1;
#endif

#ifndef NOTCPMAIN
 if(!s->isudp){
	sock=nssocket(srv, &srv->so, srv->so.state, NS_IN, SASOCK(&srv->intsa), SOCK_STREAM,
#ifdef WITH_UN
        	    *SAFAMILY(&srv->intsa) == AF_UNIX? 0 :
#endif
		    IPPROTO_TCP
	);
 }
#endif
#ifndef NOUDPMAIN
 if(s->isudp){
	sock=nssocket(srv, &srv->so, srv->so.state, NS_IN, SASOCK(&srv->intsa), SOCK_DGRAM, IPPROTO_UDP);
 }
#endif
 if( sock == INVALID_SOCKET) {
	perror("socket()");
	return -2;
 }
 setopts(sock, &srv->lissockopts, srv->maxseg);
#ifdef _WIN32
 ioctlsocket(sock, FIONBIO, &ul);
#else
 fcntl(sock,F_SETFL,O_NONBLOCK | fcntl(sock,F_GETFL));
#endif
 srv->srvsock = sock;
#if defined SO_BINDTODEVICE || defined IP_BOUND_IF
 if(bindtodevice(&srv->so, srv->so.state, sock, srv->ibindtodevice, *SAFAMILY(&srv->intsa))) {
	dolog(defparam, (unsigned char *)"failed to bind device");
	return -12;
 }
#endif
#ifdef WITH_UN
 if(*SAFAMILY(&srv->intsa) == AF_UNIX){
	struct sockaddr_un *sun = (struct sockaddr_un *)&srv->intsa;
	if(*sun->sun_path)unlink(sun->sun_path);
 }
#endif
 for(sleeptime = SLEEPTIME * 100; srv->so._bind(srv->so.state, sock, (struct sockaddr*)&srv->intsa, SASIZE(&srv->intsa))==-1; usleep(sleeptime)) {
	sprintf((char *)buf, "bind(): %s", strerror(errno));
	if(!srv->silent)dolog(defparam, buf);
	sleeptime = (sleeptime<<1);
	if(!sleeptime) return -3;
 }
#ifdef WITH_UN
 unbound(&srv->intsa, &srv->undev, &srv->unino);
#endif
#ifndef NOTCPMAIN
 if(!s->isudp){
	if(srv->so._listen (srv->so.state, sock, srv->backlog?srv->backlog : 1+(srv->maxchild>>3))==-1) {
		sprintf((char *)buf, "listen(): %s", strerror(errno));
		if(!srv->silent)dolog(defparam, buf);
		return -4;
	}
 }
#endif
#ifndef NOUDPMAIN
 if(s->isudp) defparam->clisock = sock;
#endif
 srv->fds.fd = sock;
 srv->fds.events = POLLIN;

 if(!srv->silent){
	sprintf((char *)buf, "Accepting connections [%"PRIu64"/%"PRIu64"]", (uint64_t)getpid(), (uint64_t)pthread_self());
	dolog(defparam, buf);
 }
 return 0;
}

#ifndef STDMAIN
/* -ol options that act only when set before bind(): a listening socket
   differing in them is another socket. The rest are set on a socket taken
   over, those no longer asked for turned off. */
static int bindtimeopt(const char *name){
 return !strncmp(name, "SO_REUSE", 8) || !strcmp(name, "SO_EXCLUSIVEADDRUSE") ||
	!strcmp(name, "SO_PORT_SCALABILITY") || !strcmp(name, "IP_TRANSPARENT") ||
	!strcmp(name, "TCP_FASTOPEN");
}

/* Whether a socket with the options of l can be made one with those of b:
   the same bind-time ones, with the same values; TCP_MAXSEG, whose default
   is not 0, cannot be turned off again. */
static int sameoptset(struct listener *l, const struct sockoptset *b){
 const struct sockoptset *a = &l->opts;
 int i;

	for(i = 0; sockopts[i].optname && i < MAXSOCKOPTS; i++){
		unsigned bit = 1u << i;

		if(bindtimeopt(sockopts[i].optname)){
			if((a->set & bit) != (b->set & bit)) return 0;
			if((a->set & bit) && a->value[i] != b->value[i]) return 0;
		}
#ifdef TCP_MAXSEG
		else if(sockopts[i].opt == TCP_MAXSEG && *sockopts[i].optname == 'T' &&
			(a->set & bit) && !(b->set & bit)) return 0;
#endif
	}
	return 1;
}

static int sameopts(struct listener *l, struct srvparam *srv){
	return sameoptset(l, &srv->lissockopts);
}

/* Sets the options of srv on the socket of l taken over: those given, and
   off those which l had and srv has not. */
static void takeopts(struct listener *l, struct srvparam *srv){
 struct sockoptset off;
 int i;

 memset(&off, 0, sizeof(off));
 for(i = 0; sockopts[i].optname && i < MAXSOCKOPTS; i++){
	unsigned bit = 1u << i;

	if((l->opts.set & bit) && !(srv->lissockopts.set & bit) && !bindtimeopt(sockopts[i].optname))
		off.set |= bit;
 }
 if(off.set) setopts(l->sock, &off, 0);
 setopts(l->sock, &srv->lissockopts, srv->maxseg);
 _3proxy_mutex_lock(&listener_mutex);
 l->opts = srv->lissockopts;
 l->maxseg = srv->maxseg;
 _3proxy_mutex_unlock(&listener_mutex);
}

static int samelistener(struct listener *l, struct srvparam *srv, int isudp){
 if(l->isudp != isudp || l->cbdest) return 0;
#ifdef __linux__
 if(!samestr(l->netns, srv->inetns)) return 0;
#endif
#if defined SO_BINDTODEVICE || defined IP_BOUND_IF
 if(!samestr(l->device, srv->ibindtodevice)) return 0;
#endif
 return SASIZE(&l->sa) == SASIZE(&srv->intsa) &&
	!memcmp(&l->sa, &srv->intsa, SASIZE(&srv->intsa)) &&
	sameopts(l, srv);
}

/* samelistener without the options: the address, and what else makes a
   socket of a place. */
static int samelistener_noopts(struct listener *l, struct srvparam *srv, int isudp){
 if(l->isudp != isudp || l->cbdest) return 0;
#ifdef __linux__
 if(!samestr(l->netns, srv->inetns)) return 0;
#endif
#if defined SO_BINDTODEVICE || defined IP_BOUND_IF
 if(!samestr(l->device, srv->ibindtodevice)) return 0;
#endif
 return SASIZE(&l->sa) == SASIZE(&srv->intsa) &&
	!memcmp(&l->sa, &srv->intsa, SASIZE(&srv->intsa));
}

/* Whether a service takes over a reserved port: the socket is bound
   already, so the options which act only before bind() cannot follow the
   service's wishes — it must name them the same, or not name them at all.
   The rest of its options are set on the socket when it is taken. */
/* Whether a service takes over a reserved port: the socket is bound
   already, so it is what the reservation made of it — the options which
   act only before bind() can follow neither's wishes but their author's,
   and the service's other options are set on it when it is taken. */
static int samereservation(struct listener *l, struct srvparam *srv, int isudp){
	return samelistener_noopts(l, srv, isudp);
}

/* Whether s goes on listener l: one connecting back (-r) on the
   pseudo-listener of the place it connects to, any other on the socket for
   its address. */
static int listenerfor(struct listener *l, struct srvstart *s){
 if(!s->isudp && s->iscbc) return l->cbdest && s->cbc_string && !strcmp(l->cbdest, (char *)s->cbc_string);
 return !l->cbdest && samelistener(l, &s->srv, s->isudp);
}

static int listenerhas(struct listener *l, struct extparam *config){
 struct srvparam *o;

 for(o = l->owners; o; o = o->lisnext) if(o->config == config) return 1;
 return 0;
}

/* A prepared service, before it starts and before, on a reload, the old
   services are told to stop: it joins the listener another service of its
   configuration has for the same address, or takes over one an older
   configuration's services accept on, one of a service of its type first.
   Otherwise it gets a listener of its own, its socket opened when it
   starts. A service connecting back has a pseudo-listener without a socket
   for the place it connects to, which several of its services may share
   too. Without memory for a listener the service keeps its socket to
   itself. */
void mainclaim(void *service){
 struct srvstart *s = (struct srvstart *)service;
 struct srvparam *srv = &s->srv;
 struct listener *l, *found = NULL, *newl;

 /* The slot it keeps for its next client taken first: once on the
    listener, it is where the clients of older services move after a reload
    (reattach()), which must find that slot taken, as it is once the service
    accepts, and not take more than the others of its maxconn. */
 if(!s->isudp && !s->haveslot && !_3proxy_sem_timedlock(srv->childslots, 0)) s->haveslot = 1;
 /* made beforehand, as the mutex is held from finding a listener to
    joining it, lest its last service let go of it meanwhile */
 if((newl = malloc(sizeof(*newl)))){
	memset(newl, 0, sizeof(*newl));
	newl->sock = INVALID_SOCKET;
	newl->isudp = s->isudp;
	newl->maxseg = srv->maxseg;
	newl->sa = srv->intsa;
	newl->opts = srv->lissockopts;
	newl->optversion = srv->version;
	if((!s->isudp && s->iscbc && s->cbc_string && !(newl->cbdest = strdup((char *)s->cbc_string)))
#ifdef __linux__
	    || (srv->inetns && !(newl->netns = strdup(srv->inetns)))
#endif
#if defined SO_BINDTODEVICE || defined IP_BOUND_IF
	    || (srv->ibindtodevice && !(newl->device = strdup(srv->ibindtodevice)))
#endif
	){
		free(newl->cbdest);
		free(newl->netns);
		free(newl->device);
		free(newl);
		newl = NULL;
	}
	else {
		_3proxy_mutex_init(&newl->open_mutex);
		listenerstats_init(newl);
	}
 }
 _3proxy_mutex_lock(&listener_mutex);
 for(l = listeners; l; l = l->next){
		/* a reserved port: no service of it, its socket open; a service
		   of the address takes it over. A listener whose services are
		   gone, their last clients draining, has no socket to give */
		if(!l->owners){
			if(l->sock != INVALID_SOCKET && samereservation(l, srv, s->isudp)){
				found = l;
				break;
			}
			continue;
		}
		if(!listenerfor(l, s)) continue;
		if(listenerhas(l, srv->config)){
			found = l;
			break;
		}
		if(!found || (l->owners->service == srv->service && found->owners->service != srv->service))
			found = l;
	}
 if(!found && (found = newl)){
	newl = NULL;
	found->next = listeners;
	listeners = found;
 }
 if(found){
	srv->lisnext = found->owners;
	found->owners = srv;
	found->users++;
	srv->listener = found;
 }
 _3proxy_mutex_unlock(&listener_mutex);
 if(newl){
	_3proxy_mutex_destroy(&newl->open_mutex);
	listenerstats_destroy(newl);
	free(newl->cbdest);
	free(newl->netns);
	free(newl->device);
	free(newl);
 }
}

/* A service stops accepting: once the last of the listener's services has,
   the socket is closed, so that connections do not queue up on it. */
static void listenerstop(struct srvparam *srv){
 struct listener *l = srv->listener;
 struct srvparam **op;
 SOCKET sock = INVALID_SOCKET;
 struct udpsession *hand = NULL;

 _3proxy_mutex_lock(&listener_mutex);
 for(op = &l->owners; *op; op = &(*op)->lisnext) if(*op == srv){
	*op = srv->lisnext;
	srv->lisnext = NULL;
	break;
 }
 if(!l->owners){
	sock = l->sock;
	l->sock = INVALID_SOCKET;
	/* sessions handed over with no service left to adopt them */
	hand = l->udphand;
	l->udphand = NULL;
 }
 _3proxy_mutex_unlock(&listener_mutex);
#ifndef NOUDPMAIN
 udpendall(hand, 26);
#endif
 if(sock == INVALID_SOCKET) return;
 so._closesocket(so.state, sock);
#ifdef WITH_UN
 ununlink(&l->sa, l->undev, l->unino);
#endif
}

/* A service lets go of its listener once its last client is gone, having
   stopped accepting before; the last to let go frees it. */
static void listenerrelease(struct srvparam *srv){
 struct listener *l = srv->listener, **lp;
 int last;

 srv->listener = NULL;
 _3proxy_mutex_lock(&listener_mutex);
 last = !--l->users;
 if(last) for(lp = &listeners; *lp; lp = &(*lp)->next) if(*lp == l) {
	*lp = l->next;
	break;
 }
 _3proxy_mutex_unlock(&listener_mutex);
 if(!last) return;
 _3proxy_mutex_destroy(&l->open_mutex);
 listenerstats_destroy(l);
 if(l->netns) free(l->netns);
 if(l->device) free(l->device);
 if(l->cbdest) free(l->cbdest);
 free(l);
}

/* Gives back a client's slot in a service it was not a child of. */
static void slotrelease(struct srvparam *srv){
 _3proxy_mutex_lock(&srv->counter_mutex);
 _3proxy_sem_unlock(srv->childslots);
 _3proxy_mutex_unlock(&srv->counter_mutex);
}

/* The port command: the listening socket opened here, at the time the
   configuration is read, while the rights to open a privileged port may
   still be had — before setuid and chroot. A service of the configuration
   on the same address, of the same type, takes the socket over when it
   starts; a port no service takes stays reserved while the configuration
   in force has it: a reload drops it unless the new configuration
   reserves it anew or a service of it claims it — after chroot only the
   usage of the socket keeps it. A reservation of the configuration
   before already holds the port: its socket is shared, the holds dropped
   when the configurations that made them are left or a reload without
   a claim on it comes. NULL if the socket cannot be opened. */
void * mainreserve(int isudp, PROXYSOCKADDRTYPE *sa, const struct sockoptset *opts, int maxseg){
 struct listener *l, *nl;
 SOCKET sock;

	if(!(nl = malloc(sizeof(*nl)))) return NULL;
	memset(nl, 0, sizeof(*nl));
	nl->isudp = isudp;
	nl->sa = *sa;
	nl->opts = *opts;
	nl->maxseg = maxseg;
	/* older than the configuration being read: a service taking the
	   socket over applies its own options to it, as one of a
	   configuration before does */
	nl->optversion = conf->version - 1;
	nl->sock = INVALID_SOCKET;
	_3proxy_mutex_lock(&listener_mutex);
	for(l = listeners; l; l = l->next){
		if(l->isudp != isudp || l->cbdest || l->sock == INVALID_SOCKET) continue;
		if(SASIZE(&l->sa) != SASIZE(sa) || memcmp(&l->sa, sa, SASIZE(sa))) continue;
		if(!sameoptset(l, opts)) continue;
		l->users++;			/* this reservation's hold with it */
		_3proxy_mutex_unlock(&listener_mutex);
		free(nl);
		return l;
	}
	sock = so._socket(so.state, SASOCK(sa), isudp? SOCK_DGRAM: SOCK_STREAM,
		isudp? IPPROTO_UDP: IPPROTO_TCP);
	if(sock == INVALID_SOCKET){
		_3proxy_mutex_unlock(&listener_mutex);
		free(nl);
		return NULL;
	}
	setopts(sock, opts, maxseg);
#ifndef _WIN32
	fcntl(sock, F_SETFL, O_NONBLOCK | fcntl(sock, F_GETFL));
#else
	{
	unsigned long ul = 1;
	ioctlsocket(sock, FIONBIO, &ul);
	}
#endif
	if(so._bind(so.state, sock, (struct sockaddr *)sa, SASIZE(sa)) == -1 ||
	   (!isudp && so._listen(so.state, sock, 1+(conf->maxchild>>3)) == -1)){
		so._closesocket(so.state, sock);
		_3proxy_mutex_unlock(&listener_mutex);
		free(nl);
		return NULL;
	}
	nl->sock = sock;
	nl->users = 1;			/* the reservation's hold */
	_3proxy_mutex_init(&nl->open_mutex);
	listenerstats_init(nl);
	nl->next = listeners;
	listeners = nl;
	_3proxy_mutex_unlock(&listener_mutex);
	return nl;
}

/* The configuration which made the reservation is left: its hold on the
   listener is given back, the socket closed and the listener freed by
   whoever lets go of it last, a reservation or the clients of a service. */
void maindropreserved(void *v){
 struct listener *l = (struct listener *)v, **lp;
 SOCKET sock = INVALID_SOCKET;
 struct udpsession *hand = NULL;
 int last;

	_3proxy_mutex_lock(&listener_mutex);
	last = !--l->users;
	if(last) for(lp = &listeners; *lp; lp = &(*lp)->next) if(*lp == l){
		*lp = l->next;
		sock = l->sock;
		l->sock = INVALID_SOCKET;
		hand = l->udphand;
		l->udphand = NULL;
		break;
	}
	_3proxy_mutex_unlock(&listener_mutex);
#ifndef NOUDPMAIN
	udpendall(hand, 26);
#endif
	if(sock != INVALID_SOCKET) so._closesocket(so.state, sock);
	if(!last) return;
#ifdef WITH_UN
	ununlink(&l->sa, l->undev, l->unino);
#endif
	_3proxy_mutex_destroy(&l->open_mutex);
	listenerstats_destroy(l);
	if(l->netns) free(l->netns);
	if(l->device) free(l->device);
	if(l->cbdest) free(l->cbdest);
	free(l);
}

/* After a reload, unless noforce: a client goes by the rules of a newest
   service of its type on its listener, now accepting there, re-authenticated
   as it if auth is set. It takes one of that service's maxconn slots,
   which counts it there and keeps the service, and its configuration,
   until the client is done; a slot it held in a service before is given
   back. 0 to go on, or the code to end the connection with: 26 if no
   service of its type is there now, 27 if none of those has a slot free,
   or what the authentication says. */
int reattach(struct clientparam *param, int auth){
 struct srvparam *cur = PSRV(param), *newest, *orig, *o;
 int version = runconf->version, res, newv = 0;

 /* without a listener (connecting back) nothing replaces it */
 if(!cur->listener){
	param->version = version;
	return 0;
 }
 _3proxy_mutex_lock(&listener_mutex);
 for(o = cur->listener->owners; o; o = o->lisnext) if(o->version > newv) newv = o->version;
 if(newv <= cur->version){
	/* the old services have not let go of the socket yet */
	_3proxy_mutex_unlock(&listener_mutex);
	return 0;
 }
 /* one of the newest services of the client's type with a slot free;
    param->service: the old service is a zombie by now. While it accepts
    such a service is not freed, nor after the client has its slot. */
 res = 26;
 newest = NULL;
 for(o = cur->listener->owners; o; o = o->lisnext){
	if(o->version != newv || o->service != param->service) continue;
	if(!_3proxy_sem_timedlock(o->childslots, 0)){
		newest = o;
		break;
	}
	res = 27;
 }
 _3proxy_mutex_unlock(&listener_mutex);
 if(!newest) return res;
 if(param->newsrv) slotrelease(param->newsrv);
 param->newsrv = newest;
 param->version = version;
 if(!auth) return 0;
 /* authenticated as the newest service's client: its access lists, users,
    limits and counters */
 orig = param->srv;
 param->srv = newest;
 res = (*newest->authfunc)(param);
 param->srv = orig;
 return res;
}

#endif

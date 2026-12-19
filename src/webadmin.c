/*
   3APA3A simplest proxy server
   (c) 2002-2026 by Vladimir Dubrovin <vlad@3proxy.org>

   please read License Agreement

*/

#include "proxy.h"

#ifdef WITH_HTTPSRV

#include <stdarg.h>

#define RETURN(xxx) { param->res = xxx; goto CLEANRET; }

#define LINESIZE 65536

FILE * confopen();
extern void decodeurl(unsigned char *s, int filter);



struct printparam {
	char buf[1024];
	int inbuf;
	struct clientparam *cp;
};

static void stdpr(struct printparam* pp, char *buf, int inbuf){
	if((pp->inbuf + inbuf > 1024) || !buf) {
		socksend(pp->cp, pp->cp->clisock, (unsigned char *)pp->buf, pp->inbuf, pp->cp->srv->timeouts[STRING_S]);
		pp->inbuf = 0;
		if(!buf) return;
	}
	if(inbuf >= 1000){
		socksend(pp->cp, pp->cp->clisock, (unsigned char *)buf, inbuf, pp->cp->srv->timeouts[STRING_S]);		
	}
	else {
		memcpy(pp->buf + pp->inbuf, buf, inbuf);
		pp->inbuf += inbuf;
	}
}

static void stdcbf(void *cb, char *buf, int inbuf){
	int delay = 0;
	int i;

	for(i = 0; i < inbuf; i++){
		switch(buf[i]){
			case '&':
				if(delay){
					stdpr((struct printparam*)cb, buf+i-delay, delay);
					delay = 0;
				}
				stdpr((struct printparam*)cb, "&amp;", 5);
				break;
			case '<':
				if(delay){
					stdpr((struct printparam*)cb, buf+i-delay, delay);
					delay = 0;
				}
				stdpr((struct printparam*)cb, "&lt;", 4);
				break;
			case '>':
				if(delay){
					stdpr((struct printparam*)cb, buf+i-delay, delay);
					delay = 0;
				}
				stdpr((struct printparam*)cb, "&gt;", 4);
				break;
			default:
				delay++;
				break;
		}
	}
	if(delay){
		stdpr((struct printparam*)cb, buf+i-delay, delay);
	}
}

/*
static char * templateprint(struct printparam* pp, int *level, struct dictionary *dict, char * template){
	char *s, *s2;
	for(; template && *template; ){
		if(!( s = strchr(template, '<'))){
			stdpr(pp, template, (int)strlen(template));
			return template + strlen(template);
		}
		if(s[1] != '%' || s[2] == '%'){
			stdpr(pp, template, (int)(s - template) + 1);
			template = s + 1;
			continue;
		}
		if(s[2] == '/' && (s2 = strchr(s + 2, '>')) && *(s2 - 1) == '%'){
			if(--*level < 0) return NULL;
			return s2 + 1;
		}
	}
	return template;
}
*/

static void printstr(struct printparam* pp, char* str){
	stdpr(pp, str, str?(int)strlen(str):0);
}

static void printval(void *value, int type, int level, struct printparam* pp){
	struct node pn, cn;
	struct property *p;
	int i, pi;

	pn.iteration = NULL;
	pn.parent = NULL;
	pn.type = type;
	pn.value =  value;

	printstr(pp, "<item>");
	for(pi = 0; pi < (int)datatypes[type].properties_count; ) {
		p = datatypes[type].properties + pi;
		cn.iteration = NULL;
		cn.parent = &pn;
		cn.type = p->type;
		cn.value =  (*p->e_f)(&pn);
		if(cn.value){
			for(i = 0; i < level; i++) printstr(pp, "\t");
			if(strcmp(p->name, "next")){
				printstr(pp, "<parameter>");
				printstr(pp, "<name>");
				printstr(pp, p->name);
				printstr(pp, "</name>");
				printstr(pp, "<type>");
				printstr(pp, datatypes[p->type].type);
				printstr(pp, "</type>");
				printstr(pp, "<description>");
				printstr(pp, p->description);
				printstr(pp, "</description>");
			}
			if(datatypes[p->type].p_f){
				printstr(pp, "<value><![CDATA[");
				(*datatypes[p->type].p_f)(&cn, stdcbf, pp);
				printstr(pp, "]]></value>\n");
				printstr(pp, "</parameter>");
			}
			else {
				if(!strcmp(p->name, "next")){
/*					printstr(pp, "<!-- -------------------- -->\n"); */
					printstr(pp, "</item>\n<item>");
					pi = 0;
					pn.value = value = cn.value;
					continue;
				}
				else {
					printstr(pp, "\n");
					printval(cn.value, cn.type, level+1, pp);
					printstr(pp, "</parameter>");
				}
			}
		}
		pi++;
	}
	printstr(pp, "</item>");
}


char * admin_stringtable[]={
	"HTTP/1.0 401 Authentication Required\r\n"
	"WWW-Authenticate: Basic realm=\"proxy\"\r\n"
	"Connection: close\r\n"
	"Content-type: text/html; charset=us-ascii\r\n"
	"\r\n"
	"<html><head><title>401 Authentication Required</title></head>\r\n"
	"<body><h2>401 Authentication Required</h2><h3>Access to requested resource disallowed by administrator or you need valid username/password to use this resource</h3></body></html>\r\n",

	"HTTP/1.0 200 OK\r\n"
	"Connection: close\r\n"
	"Expires: Thu, 01 Dec 1994 16:00:00 GMT\r\n"
	"Cache-Control: no-cache\r\n"
	"Content-type: text/html\r\n"
	"\r\n"
	"<http><head><title>%s configuration page</title></head>\r\n"
	"<table width=\'100%%\' border=\'0\'>\r\n"
	"<tr><td width=\'150\' valign=\'top\'>\r\n"
	"<h2>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"
	"&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;</h2>\r\n"
	"<A HREF=\'/C'>Counters</A><br>\r\n"
	"<A HREF=\'/R'>Reload</A><br>\r\n"
	"<A HREF=\'/S'>Running Services</A><br>\r\n"
	"<A HREF=\'/M'>Metrics</A>\r\n"
	"</td><td>"
	"<h2>%s %s configuration</h2>",

	"HTTP/1.0 200 OK\r\n"
	"Connection: close\r\n"
	"Cache-Control: no-cache\r\n"
	"Content-type: text/xml; charset=utf-8\r\n"
	"Content-disposition: inline; filename=running.xml\r\n"
	"\r\n"
	"<?xml version=\"1.0\"?>\r\n"
	"<?xml-stylesheet href=\"/SX\" type=\"text/css\"?>\r\n"
	"<services>\r\n"
	"<description>Services currently running and connected clients</description>\r\n",

	"</services>\r\n",


	"HTTP/1.0 200 OK\r\n"
	"Connection: close\r\n"
	"Cache-Control: no-cache\r\n"
	"Content-type: text/css\r\n"
	"\r\n"
	"services {\r\n"
	"	display: block;\r\n"
	"	margin: 10px auto 10px auto;\r\n"
	"	width: 80%;\r\n"
	"	background: black;\r\n"
	"	font-family: sans-serif;\r\n"
	"	font-size: small;\r\n"
	"	color: silver;\r\n"
	"	}\r\n"
	"item {\r\n"
	"	display: block;\r\n"
	"	margin-bottom: 10px;\r\n"
	"	border: 2px solid #CCC;\r\n"
	"	padding: 10px;\r\n"
	"	spacing: 2px;\r\n"
	"	}\r\n"
	"parameter {\r\n"
	"	display: block;\r\n"
	"	padding: 2px;\r\n"
	"	margin-top: 10px;\r\n"
	"	border: 1px solid grey;\r\n"
	"	background: #EEE;\r\n"
	"	color: black;\r\n"
	"	}\r\n"
	"name {\r\n"
	"	display: inline;\r\n"
	"	float: left;\r\n"
	"	margin-right: 5px;\r\n"
	"	font-weight: bold;\r\n"
	"	}\r\n"
	"type {\r\n"
	"	display: inline;\r\n"
	"	font-size: x-small;\r\n"
	"	margin-right: 5px;\r\n"
	"	color: #666;\r\n"
	"	white-space: nowrap;\r\n"
	"	font-style: italic;\r\n"
	"	}\r\n"
	"description {\r\n"
	"	display: inline;\r\n"
	"	margin-right: 5px;\r\n"
	"	white-space: nowrap;\r\n"
	"	}\r\n"
	"value {\r\n"
	"	display: block;\r\n"
	"	margin-right: 5px;\r\n"
	"	}\r\n",


	"<br /><br /><br /><br /><br /><br /><br /><br /><br /><br /><br />\r\n"
	"<pre><font size=\'-2\'><b>"
	COPYRIGHT
	"</b></font>\r\n"
	"</td></tr></table></body></html>",

	"<h3>Counters</h3>\r\n"
	"<table border = \'1\'>\r\n"
	"<tr align=\'center\'><td>Action</td><td>#/Desc</td><td>Active</td>"
	"<td>Users</td><td>Source Address</td><td>Destination Address</td>"
	"<td>Port</td>"
	"<td>Limit</td><td>Units</td><td>Value</td>"
	"<td>Reset</td><td>Updated</td><td>Position</td></tr>\r\n",

	"</table>\r\n",

	"HTTP/1.0 200 OK\r\n"
	"Connection: close\r\n"
	"Cache-Control: no-cache\r\n"
	"Expires: Thu, 01 Dec 1994 16:00:00 GMT\r\n"
	"Content-type: text/plain; version=0.0.4; charset=utf-8\r\n"
	"\r\n",

	NULL
};

#define authreq admin_stringtable[0]
#define ok admin_stringtable[1]
#define xml admin_stringtable[2]
#define postxml admin_stringtable[3]
#define style admin_stringtable[4]
#define tail admin_stringtable[5]
#define counters admin_stringtable[6]
#define counterstail admin_stringtable[7]
#define metricshdr admin_stringtable[8]


/* Appends to buf, which holds used bytes and has size bytes in all,
   without writing past its end. Returns the new length before NUL. */
static int appendf(char *buf, int size, int used, const char *fmt, ...){
	int n;
	va_list ap;

	if(used >= size - 1) return size - 1;
	va_start(ap, fmt);
	n = vsnprintf(buf + used, (size_t)(size - used), fmt, ap);
	va_end(ap);
	if(n < 0) return used;
	if(n >= size - used) return size - 1;
	return used + n;
}

static int printportlist(char *buf, int bufsize, struct portlist* pl, char * delim){
	int printed = 0;

	for(; pl; pl = pl->next){
		if(printed >= bufsize - 1) break;
		if(pl->startport != pl->endport)
			printed = appendf(buf, bufsize, printed, "%hu-%hu%s", pl->startport, pl->endport, pl->next?delim:"");
		else {
/*
			struct servent  *se=NULL;
			if(pl->startport)se = getservbyport((int)ntohs(pl->startport), NULL);
			printed += sprintf(buf+printed, "%hu(%s)%s", pl->startport, se?se->s_name:"unknown", pl->next?delim:"");
*/
			printed = appendf(buf, bufsize, printed, "%hu%s", pl->startport, pl->next?delim:"");
		}
		if(printed >= bufsize - 1) return printed;
	}
	if(pl && bufsize - printed >= 4) {
		memcpy(buf + printed, "...", 4);
		printed += 3;
	}
	return printed;
}


static int printuserlist(char *buf, int bufsize, struct userlist* ul, char * delim){
	int printed = 0;

	for(; ul; ul = ul->next){
		if(printed >= bufsize - 1) break;
		printed = appendf(buf, bufsize, printed, "%s%s", ul->user, ul->next?delim:"");
		if(printed >= bufsize - 1) return printed;
	}
	if(ul && bufsize - printed >= 4) {
		memcpy(buf + printed, "...", 4);
		printed += 3;
	}
	return printed;
}


int printiple(char *buf, struct iplist* ipl);

static int printiplist(char *buf, int bufsize, struct iplist* ipl, char * delim){
	int printed = 0;
	for(; ipl; ipl = ipl->next){
		if(bufsize - printed <= 128) break;
		printed += printiple(buf+printed, ipl);
		if(printed >= bufsize - 1) {
			buf[bufsize - 1] = 0;
			return bufsize - 1;
		}
	}
	if(ipl && bufsize - printed >= 4) {
		memcpy(buf + printed, "...", 4);
		printed += 3;
	}
	else if(printed < bufsize) buf[printed] = 0;
	return printed;
}

/* The admin pages are http operations: the service, request parsing and
   authorization belong to httpsrv, and what is left here is the page itself.
   A star in the url carries the selector the pages used to read out of the
   path, so /C with a star gives D2 or S2 to disable or enable a counter. */

static char * admin_open(struct printparam *pp, struct clientparam *param)
{
	char *buf;

	pp->inbuf = 0;
	pp->cp = param;

	buf = malloc(LINESIZE);
	if(!buf) return NULL;

	snprintf(buf, LINESIZE, ok,
		(param->srv->config && param->srv->config->stringtable && param->srv->config->stringtable[2])?
			(char *)param->srv->config->stringtable[2] : "3proxy",
		(param->srv->config && param->srv->config->stringtable && param->srv->config->stringtable[2])?
			(char *)param->srv->config->stringtable[2] : "3[APA3A] tiny proxy",
		(param->srv->config && param->srv->config->stringtable && param->srv->config->stringtable[3])?
			(char *)param->srv->config->stringtable[3] : "");
	printstr(pp, buf);
	return buf;
}

static void admin_close(struct printparam *pp, char *buf)
{
	printstr(pp, tail);
	printstr(pp, NULL);
	if(buf) free(buf);
}

int op_admin(struct httpreq *r, const unsigned char *params)
{
	struct printparam pp;
	char *buf;

	buf = admin_open(&pp, r->param);
	if(!buf) return 1;
	printstr(&pp, (char *)r->param->srv->config->stringtable[WEBBANNERS]);
	admin_close(&pp, buf);
	return 0;
}

int op_admin_counters(struct httpreq *r, const unsigned char *params)
{
	struct clientparam *param = r->param;
	struct printparam pp;
	char *buf;
	const char *sel;
	struct extparam *cfg;
	int limited;

	limited = param->srv->s_option;
	/* In limited mode a counter may be looked at but not switched. */
	sel = limited? "" : r->path + r->globstart;

	buf = admin_open(&pp, param);
	if(!buf) return 1;

		printstr(&pp, counters);
		{
			struct trafcount *cp; 
			int num = 0;
			cfg = confget();
			for(cp = cfg? cfg->trafcounter : NULL; cp; cp = cp->next, num++){
			 int inbuf = 0;
			 int disabled;
			 uint64_t used = 0, limit = cp->traflim64;
			 time_t cleared = 0, updated = 0;

			 if(cp->ace && (limited || param->redirected)){
				if(!ACLmatches(cp->ace, param))continue;
			 }
			 _3proxy_mutex_lock(&tc_mutex);
			 if(sel[0] == 'S' && atoi(sel+1) == num) cp->disabled=0;
			 if(sel[0] == 'D' && atoi(sel+1) == num) cp->disabled=1;
			 disabled = cp->disabled;
			 if(cp->v){
				used = cp->v->traf64;
				cleared = cp->v->cleared;
				updated = cp->v->updated;
			 }
			 _3proxy_mutex_unlock(&tc_mutex);
			 inbuf = appendf(buf, LINESIZE, inbuf, "<tr><td>%s</td><td>", cp->ace?aceaction(cp->ace->action):"-");
			 if(cp->number || cp->comment)
				inbuf = appendf(buf, LINESIZE, inbuf, "%d/%s</td>" , cp->number,
						(cp->comment)?cp->comment:"&nbsp;");
			else
				inbuf = appendf(buf, LINESIZE, inbuf, " - </td>");

			inbuf = appendf(buf, LINESIZE, inbuf, "<td><A HREF=\'/C%c%d\'>%s</A></td><td>",
						(disabled)?'S':'D',
						num,
						(disabled)?"NO":"YES"
					);
			 if(!cp->ace || !cp->ace->users){
				inbuf = appendf(buf, LINESIZE, inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printuserlist(buf+inbuf, LINESIZE-inbuf, cp->ace->users, ",<br />\r\n");
			 }
			 inbuf = appendf(buf, LINESIZE, inbuf, "</td><td>");
			 if(!cp->ace || !cp->ace->src){
				inbuf = appendf(buf, LINESIZE, inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printiplist(buf+inbuf, LINESIZE-inbuf, cp->ace->src, ",<br />\r\n");
			 }
			 inbuf = appendf(buf, LINESIZE, inbuf, "</td><td>");
			 if(!cp->ace || !cp->ace->dst){
				inbuf = appendf(buf, LINESIZE, inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printiplist(buf+inbuf, LINESIZE-inbuf, cp->ace->dst, ",<br />\r\n");
			 }
			 inbuf = appendf(buf, LINESIZE, inbuf, "</td><td>");
			 if(!cp->ace || !cp->ace->ports){
				inbuf = appendf(buf, LINESIZE, inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printportlist(buf+inbuf, LINESIZE-inbuf, cp->ace->ports, ",<br />\r\n");
			 }
			 if(cp->ace && (cp->ace->action == NOCOUNTIN || cp->ace->action == NOCOUNTOUT || cp->ace->action == NOCOUNTALL)) {
			  inbuf = appendf(buf, LINESIZE, inbuf,
					"</td><td colspan=\'6\' align=\'center\'>exclude from limitation</td></tr>\r\n"
				 );
			 }
			 else {
			  inbuf = appendf(buf, LINESIZE, inbuf,
					"</td><td>%"PRIu64"</td>"
					"<td>MB%s</td>"
					"<td>%"PRIu64".%"PRIu64"</td>"
					"<td>%s</td>",
				 limit / (1024 * 1024),
				 rotations[cp->type],
				 used / (1024 * 1024),
				 (((used/16) *10) / (64*1024))%10,
				 cleared?ctime(&cleared):"never"
				);
			 inbuf = appendf(buf, LINESIZE, inbuf,
					"<td>%s</td>"
					"<td>%i</td>"
					"</tr>\r\n",

				 updated?ctime(&updated):"never",
				 cp->number
				);
			 }
			 printstr(&pp, buf);
			}
			if(cfg) confput(cfg);

		}
		printstr(&pp, counterstail);

	admin_close(&pp, buf);
	return 0;
}

int op_admin_reload(struct httpreq *r, const unsigned char *params)
{
	struct printparam pp;
	char *buf;

	buf = admin_open(&pp, r->param);
	if(!buf) return 1;

	if(r->param->srv->s_option) printstr(&pp, (char *)r->param->srv->config->stringtable[WEBBANNERS]);
	else {
		needreload = 1;
		printstr(&pp, "<h3>Reload scheduled</h3>");
	}

	admin_close(&pp, buf);
	return 0;
}

int op_admin_services(struct httpreq *r, const unsigned char *params)
{
	struct clientparam *param = r->param;
	struct printparam pp;
	const char *sel;

	if(param->srv->s_option) return op_admin(r, params);

	sel = r->path + r->globstart;

	/* This page is xml, so it carries its own headers instead of the html
	   wrapper the other pages share. */
	pp.inbuf = 0;
	pp.cp = param;

	if(sel[0] == 'X') printstr(&pp, style);
	else {
		printstr(&pp, xml);
		printstr(&pp, "<threadpool>");
		printval(&tpool, TYPE_THREADPOOL, 0, &pp);
		printstr(&pp, "</threadpool>\r\n");
		/* services unlink themselves under config_mutex */
		_3proxy_mutex_lock(&config_mutex);
		printval(runconf->services, TYPE_SERVER, 0, &pp);
		_3proxy_mutex_unlock(&config_mutex);
		printstr(&pp, postxml);
	}

	printstr(&pp, NULL);
	return 0;
}

/* --- Prometheus metrics ------------------------------------------------- */

struct metriccounter {
	unsigned counter;
	unsigned number;
	char action[32];
	char type[16];
	uint64_t value;
	uint64_t limit;
};

static int metriclabel(char *buf, int size, const char *s){
	int n = 0;

	if(size <= 0) return 0;
	for(; *s && n < size - 1; s++){
		unsigned char c = (unsigned char)*s;

		if(c == '\\' || c == '"'){
			if(n + 2 >= size) break;
			buf[n++] = '\\';
			buf[n++] = (char)c;
		}
		else if(c == '\n'){
			if(n + 2 >= size) break;
			buf[n++] = '\\';
			buf[n++] = 'n';
		}
		else buf[n++] = (char)c;
	}
	buf[n] = 0;
	return n;
}

static void metricaddress(const struct listenerstat *st, char *buf, int size){
	buf[0] = 0;
	if(size <= 0) return;
#ifdef WITH_UN
	if(*SAFAMILY(&st->sa) == AF_UNIX){
		const char *p = (const char *)SAADDR(&st->sa);
		if(p && *p) strncpy(buf, p, (size_t)size - 1);
		else strncpy(buf, "-", (size_t)size - 1);
		buf[size - 1] = 0;
		return;
	}
#endif
	if(*SAFAMILY(&st->sa) == AF_INET
#ifndef NOIPV6
	   || *SAFAMILY(&st->sa) == AF_INET6
#endif
	  ){
		myinet_ntop(*SAFAMILY(&st->sa), SAADDR(&st->sa), buf, (socklen_t)(size - 1));
		buf[size - 1] = 0;
	}
	else strncpy(buf, "-", (size_t)size - 1);
}

static void metricaddresslabels(const struct listenerstat *st, char *buf, int size){
	char addr[256], service[128];
	unsigned port = 0;

	metricaddress(st, addr, (int)sizeof(addr));
	metriclabel(service, (int)sizeof(service), st->service_name);
#ifdef WITH_UN
	if(*SAFAMILY(&st->sa) != AF_UNIX)
#endif
		port = (unsigned)ntohs(*SAPORT(&st->sa));
	snprintf(buf, (size_t)size, "service=\"%s\",address=\"%s\",port=\"%u\"",
		service, addr, port);
}

static void metrichead(struct printparam *pp, char *line, int linesize,
	const char *name, const char *type, const char *help){
	snprintf(line, (size_t)linesize, "# HELP _3proxy_%s %s\n# TYPE _3proxy_%s %s\n",
		name, help, name, type);
	printstr(pp, line);
}

static struct {
	char *name;
	char *type;
	char *help;
} srvmetrics[] = {
	{"service_start_time_seconds", "gauge", "Unix time the service was started at"},
	{"service_clients", "gauge", "Clients connected to the service"},
	{"service_clients_max", "gauge", "Clients the service serves at once (maxconn)"},
	{"service_connections_total", "counter", "Connections the service has accepted"},
	{"service_requests_total", "counter", "Requests the service has logged, by the class of the error code: denied 1-10, connect 11-19, parent 30-79, aborted 90-99, resolve 100, failed any other"},
	{"service_request_duration_seconds", "summary", "Time the logged requests took, a tunnel for as long as it was open"},
	{"service_bytes_total", "counter", "Bytes the service has passed: in is from server to client, out is from client to server"},
	{NULL, NULL, NULL}
};

static char *srvresults[SRVRESULTS] = {
	"ok", "denied", "connect", "parent", "aborted", "resolve", "failed"
};

static void print_srvmetric(struct printparam *pp, struct listenerstat *stats, size_t count, int metric){
	char line[4096], labels[512];
	char *name = srvmetrics[metric].name;
	size_t i;
	int r;

	metrichead(pp, line, (int)sizeof(line), name, srvmetrics[metric].type,
		srvmetrics[metric].help);
	for(i = 0; i < count; i++){
		struct listenerstat *st = &stats[i];

		metricaddresslabels(st, labels, (int)sizeof(labels));
		switch(metric){
		case 0:
			snprintf(line, sizeof(line), "_3proxy_%s{%s} %"PRIu64"\n",
				name, labels, (uint64_t)st->start_time);
			break;
		case 1:
			snprintf(line, sizeof(line), "_3proxy_%s{%s} %"PRIu64"\n",
				name, labels, st->clients);
			break;
		case 2:
			snprintf(line, sizeof(line), "_3proxy_%s{%s} %d\n",
				name, labels, st->maxchild);
			break;
		case 3:
			snprintf(line, sizeof(line), "_3proxy_%s{%s} %"PRIu64"\n",
				name, labels, st->accepted);
			break;
		case 4:
			for(r = 0; r < SRVRESULTS; r++){
				snprintf(line, sizeof(line),
					"_3proxy_%s{%s,result=\"%s\"} %"PRIu64"\n",
					name, labels, srvresults[r], st->requests[r]);
				printstr(pp, line);
			}
			continue;
		case 5:
			snprintf(line, sizeof(line),
				"_3proxy_%s_sum{%s} %"PRIu64".%03u\n"
				"_3proxy_%s_count{%s} %"PRIu64"\n",
				name, labels, st->request_msecs / 1000,
				(unsigned)(st->request_msecs % 1000),
				name, labels, st->request_count);
			break;
		default:
			snprintf(line, sizeof(line),
				"_3proxy_%s{%s,direction=\"in\"} %"PRIu64"\n"
				"_3proxy_%s{%s,direction=\"out\"} %"PRIu64"\n",
				name, labels, st->trafin,
				name, labels, st->trafout);
			break;
		}
		printstr(pp, line);
	}
}

static int metriccounters_snapshot(struct clientparam *param,
	struct metriccounter **out, size_t *count){
	struct extparam *cfg;
	struct trafcount *cp, **matched = NULL;
	struct metriccounter *arr = NULL;
	size_t n = 0, pos = 0, i;
	unsigned num = 0;
	int limited = param->srv->s_option;

	*out = NULL;
	*count = 0;
	cfg = confget();
	if(!cfg) return 1;
	for(cp = cfg->trafcounter; cp; cp = cp->next, num++){
		if(!cp->ace) continue;
		if((limited || param->redirected) && !ACLmatches(cp->ace, param)) continue;
		if(cp->ace->action == NOCOUNTIN || cp->ace->action == NOCOUNTOUT ||
		   cp->ace->action == NOCOUNTALL) continue;
		n++;
	}
	if(n && (!(arr = malloc(n * sizeof(*arr))) ||
		 !(matched = malloc(n * sizeof(*matched))))){
		free(arr);
		confput(cfg);
		return 1;
	}
	num = 0;
	for(cp = cfg->trafcounter; cp; cp = cp->next, num++){
		const char *type;

		if(!cp->ace) continue;
		if((limited || param->redirected) && !ACLmatches(cp->ace, param)) continue;
		if(cp->ace->action == NOCOUNTIN || cp->ace->action == NOCOUNTOUT ||
		   cp->ace->action == NOCOUNTALL) continue;
		matched[pos] = cp;
		arr[pos].counter = num;
		arr[pos].number = cp->number;
		metriclabel(arr[pos].action, (int)sizeof(arr[pos].action),
			aceaction(cp->ace->action));
		type = rotations[cp->type];
		if(type && *type == '/') type++;
		if(!type) type = "";
		metriclabel(arr[pos].type, (int)sizeof(arr[pos].type), type);
		arr[pos].limit = cp->traflim64;
		pos++;
	}
	_3proxy_mutex_lock(&tc_mutex);
	for(i = 0; i < pos; i++)
		arr[i].value = matched[i]->v? matched[i]->v->traf64 : 0;
	_3proxy_mutex_unlock(&tc_mutex);
	free(matched);
	confput(cfg);
	*out = arr;
	*count = pos;
	return 0;
}

static void print_countermetric(struct printparam *pp, struct metriccounter *cs,
	size_t count, int limit){
	char line[2048];
	const char *name = limit? "counter_limit_bytes" : "counter_bytes";
	size_t i;

	if(!count) return;
	metrichead(pp, line, (int)sizeof(line), name, "gauge",
		limit? "Traffic limit of the counter" :
			"Traffic the counter has counted since it was last reset");
	for(i = 0; i < count; i++){
		snprintf(line, sizeof(line),
			"_3proxy_%s{counter=\"%u\",number=\"%u\",action=\"%s\",type=\"%s\"} %"PRIu64"\n",
			name, cs[i].counter, cs[i].number,
			cs[i].action, cs[i].type,
			limit? cs[i].limit : cs[i].value);
		printstr(pp, line);
	}
}

int op_admin_metrics(struct httpreq *r, const unsigned char *params)
{
	struct clientparam *param = r->param;
	struct printparam pp;
	struct listenerstat *stats = NULL;
	struct metriccounter *cs = NULL;
	size_t nstats = 0, ncounters = 0, i;
	char line[4096], label[256];
	const char *version;
	int m;

	pp.inbuf = 0;
	pp.cp = param;
	printstr(&pp, metricshdr);

	version = (param->srv && param->srv->config && param->srv->config->stringtable &&
		param->srv->config->stringtable[3])?
		(char *)param->srv->config->stringtable[3] : VERSION " (" BUILDDATE ")";
	metrichead(&pp, line, (int)sizeof(line), "build_info", "gauge",
		"Version of 3proxy, the value is always 1");
	metriclabel(label, (int)sizeof(label), version);
	snprintf(line, sizeof(line), "_3proxy_build_info{version=\"%s\"} 1\n", label);
	printstr(&pp, line);

	if(!param->srv->s_option){
		stats = listenerstat_snapshot(&nstats);
		for(m = 0; srvmetrics[m].name; m++)
			print_srvmetric(&pp, stats, nstats, m);
		listenerstat_free(stats);
	}
	if(!metriccounters_snapshot(param, &cs, &ncounters)){
		print_countermetric(&pp, cs, ncounters, 0);
		print_countermetric(&pp, cs, ncounters, 1);
		free(cs);
	}

	printstr(&pp, NULL);
	return 0;
}

#endif

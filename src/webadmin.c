/*
   3APA3A simplest proxy server
   (c) 2002-2026 by Vladimir Dubrovin <vlad@3proxy.org>

   please read License Agreement

*/

#include "proxy.h"

#ifdef WITH_HTTPSRV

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
		socksend(pp->cp, pp->cp->clisock, (unsigned char *)pp->buf, pp->inbuf, conf.timeouts[STRING_S]);
		pp->inbuf = 0;
		if(!buf) return;
	}
	if(inbuf >= 1000){
		socksend(pp->cp, pp->cp->clisock, (unsigned char *)buf, inbuf, conf.timeouts[STRING_S]);		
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
#define metrics admin_stringtable[8]


static int printportlist(char *buf, int bufsize, struct portlist* pl, char * delim){
	int printed = 0;

	for(; pl; pl = pl->next){
		if(printed > (bufsize - 64)) break;
		if(pl->startport != pl->endport)
			printed += sprintf(buf+printed, "%hu-%hu%s", pl->startport, pl->endport, pl->next?delim:"");
		else {
/*
			struct servent  *se=NULL;
			if(pl->startport)se = getservbyport((int)ntohs(pl->startport), NULL);
			printed += sprintf(buf+printed, "%hu(%s)%s", pl->startport, se?se->s_name:"unknown", pl->next?delim:"");
*/
			printed += sprintf(buf+printed, "%hu%s", pl->startport, pl->next?delim:"");
		}
		if(printed > (bufsize - 64)) {
			printed += sprintf(buf+printed, "...");
			break;
		}
	}
	return printed;
}


static int printuserlist(char *buf, int bufsize, struct userlist* ul, char * delim){
	int printed = 0;

	for(; ul; ul = ul->next){
		if(printed > (bufsize - 64)) break;
		printed += sprintf(buf+printed, "%s%s", ul->user, ul->next?delim:"");
		if(printed > (bufsize - 64)) {
			printed += sprintf(buf+printed, "...");
			break;
		}
	}
	return printed;
}


int printiple(char *buf, struct iplist* ipl);

static int printiplist(char *buf, int bufsize, struct iplist* ipl, char * delim){
	int printed = 0;
	for(; ipl; ipl = ipl->next){
		if(printed > (bufsize - 128)) break;
		printed += printiple(buf+printed, ipl);
		if(printed > (bufsize - 128)) {
			printed += sprintf(buf+printed, "...");
			break;
		}
	}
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

	sprintf(buf, ok, conf.stringtable?(char *)conf.stringtable[2]:"3proxy",
		conf.stringtable?(char *)conf.stringtable[2]:"3[APA3A] tiny proxy",
		conf.stringtable?(char *)conf.stringtable[3]:"");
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
	printstr(&pp, (char *)conf.stringtable[WEBBANNERS]);
	admin_close(&pp, buf);
	return 0;
}

int op_admin_counters(struct httpreq *r, const unsigned char *params)
{
	struct clientparam *param = r->param;
	struct printparam pp;
	char *buf;
	const char *sel;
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
			for(cp = conf.trafcounter; cp; cp = cp->next, num++){
			 int inbuf = 0;

			 if(cp->ace && (limited || param->redirected)){
				if(!ACLmatches(cp->ace, param))continue;
			 }
			 if(sel[0] == 'S' && atoi(sel+1) == num) cp->disabled=0;
			 if(sel[0] == 'D' && atoi(sel+1) == num) cp->disabled=1;
			 inbuf += sprintf(buf,	"<tr><td>%s</td><td>", cp->ace?aceaction(cp->ace->action):"-");
			 if(cp->number || cp->comment)
				inbuf += sprintf(buf+inbuf, "%d/%s</td>" , cp->number,
						(cp->comment)?cp->comment:"&nbsp;");
			else
				inbuf += sprintf(buf+inbuf, " - </td>");

			inbuf += sprintf(buf+inbuf, "<td><A HREF=\'/C%c%d\'>%s</A></td><td>",
						(cp->disabled)?'S':'D',
						num,
						(cp->disabled)?"NO":"YES"
					);
			 if(!cp->ace || !cp->ace->users){
				inbuf += sprintf(buf+inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printuserlist(buf+inbuf, LINESIZE-800, cp->ace->users, ",<br />\r\n");
			 }
			 inbuf += sprintf(buf+inbuf, "</td><td>");
			 if(!cp->ace || !cp->ace->src){
				inbuf += sprintf(buf+inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printiplist(buf+inbuf, LINESIZE-512, cp->ace->src, ",<br />\r\n");
			 }
			 inbuf += sprintf(buf+inbuf, "</td><td>");
			 if(!cp->ace || !cp->ace->dst){
				inbuf += sprintf(buf+inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printiplist(buf+inbuf, LINESIZE-512, cp->ace->dst, ",<br />\r\n");
			 }
			 inbuf += sprintf(buf+inbuf, "</td><td>");
			 if(!cp->ace || !cp->ace->ports){
				inbuf += sprintf(buf+inbuf, "<center>ANY</center>");
			 }
			 else {
				inbuf += printportlist(buf+inbuf, LINESIZE-128, cp->ace->ports, ",<br />\r\n");
			 }
			 if(cp->ace && (cp->ace->action == NOCOUNTIN || cp->ace->action == NOCOUNTOUT || cp->ace->action == NOCOUNTALL)) {
			  inbuf += sprintf(buf+inbuf,	
					"</td><td colspan=\'6\' align=\'center\'>exclude from limitation</td></tr>\r\n"
				 );
			 }
			 else {
			  inbuf += sprintf(buf+inbuf,	
					"</td><td>%"PRIu64"</td>"
					"<td>MB%s</td>"
					"<td>%"PRIu64".%"PRIu64"</td>"
					"<td>%s</td>",
				 cp->traflim64 / (1024 * 1024),
				 rotations[cp->type],
				 cp->traf64 / (1024 * 1024),
				 (((cp->traf64/16) *10) / (64*1024))%10,
				 cp->cleared?ctime(&cp->cleared):"never"
				);
			 inbuf += sprintf(buf + inbuf,
					"<td>%s</td>"
					"<td>%i</td>"
					"</tr>\r\n",

				 cp->updated?ctime(&cp->updated):"never",
				 cp->number
				);
			 }
			 printstr(&pp, buf);
			}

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

	if(r->param->srv->s_option) printstr(&pp, (char *)conf.stringtable[WEBBANNERS]);
	else {
		conf.needreload = 1;
		printstr(&pp, "<h3>Reload scheduled</h3>");
	}

	admin_close(&pp, buf);
	return 0;
}

int op_admin_services(struct httpreq *r, const unsigned char *params)
{
	struct clientparam *param = r->param;
	struct printparam pp;
	char *buf;
	const char *sel;

	if(param->srv->s_option) return op_admin(r, params);

	sel = r->path + r->globstart;

	/* This page is xml, so it carries its own headers instead of the html
	   wrapper the other pages share. */
	pp.inbuf = 0;
	pp.cp = param;
	buf = NULL;

	if(sel[0] == 'X') printstr(&pp, style);
	else {
		printstr(&pp, xml);
		printval(conf.services, TYPE_SERVER, 0, &pp);
		printstr(&pp, postxml);
	}

	printstr(&pp, NULL);
	return 0;
}

/* The metrics page, in the Prometheus text format: the samples of a metric
   go together, so each metric is printed for every service in turn. */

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

/* the values of the result label, in the order of SRVRES_* */
static char *srvresults[SRVRESULTS] = {
	"ok", "denied", "connect", "parent", "aborted", "resolve", "failed"
};

/* _3proxy_: a metric name may not begin with a digit */
static void printmetrichead(struct printparam* pp, char *buf, char *name, char *type, char *help){
	sprintf(buf, "# HELP _3proxy_%s %s\n# TYPE _3proxy_%s %s\n", name, help, name, type);
	printstr(pp, buf);
}

/* A label value, escaped. */
static int printlabel(char *buf, const char *s){
	int printed = 0;

	for(; *s; s++){
		if(*s == '\\' || *s == '\"') buf[printed++] = '\\';
		buf[printed++] = (*s == '\n')? ' ' : *s;
	}
	buf[printed] = 0;
	return printed;
}

/* The labels which tell one service from another. */
static int printsrvlabels(char *buf, struct srvparam *srv){
	char addr[64];
	int printed;

	addr[0] = 0;
	myinet_ntop(*SAFAMILY(&srv->intsa), SAADDR(&srv->intsa), addr, sizeof(addr) - 1);
	printed = sprintf(buf, "service=\"%s\",address=\"",
		(srv->service >= 0 && srv->service < MAX_SERVICE)?
			(char *)conf.stringtable[SERVICES + srv->service] : "unknown");
	printed += printlabel(buf + printed, addr);
	printed += sprintf(buf + printed, "\",port=\"%hu\"", (unsigned short)ntohs(*SAPORT(&srv->intsa)));
	return printed;
}

static void printsrvmetric(struct printparam* pp, char *buf, int metric){
	struct srvparam *srv;
	char labels[256];
	char *name = srvmetrics[metric].name;
	int i, printed;

	printmetrichead(pp, buf, name, srvmetrics[metric].type, srvmetrics[metric].help);
	for(srv = conf.services; srv; srv = srv->next){
		/* may share its labels with the service started in its place */
		if(srv->service == S_ZOMBIE) continue;
		printsrvlabels(labels, srv);
		switch(metric){
			case 0:
				sprintf(buf, "_3proxy_%s{%s} %"PRIu64"\n", name, labels, (uint64_t)srv->time_start);
				break;
			case 1:
				sprintf(buf, "_3proxy_%s{%s} %d\n", name, labels, srv->childcount);
				break;
			case 2:
				sprintf(buf, "_3proxy_%s{%s} %d\n", name, labels, srv->maxchild);
				break;
			case 3:
				sprintf(buf, "_3proxy_%s{%s} %"PRIu64"\n", name, labels, srv->nconn);
				break;
			case 4:
				for(i = 0, printed = 0; i < SRVRESULTS; i++)
					printed += sprintf(buf + printed, "_3proxy_%s{%s,result=\"%s\"} %"PRIu64"\n",
						name, labels, srvresults[i], srv->nres[i]);
				break;
			case 5:
				{
					uint64_t msecs = srv->msecs, count = 0;

					for(i = 0; i < SRVRESULTS; i++) count += srv->nres[i];
					sprintf(buf,
						"_3proxy_%s_sum{%s} %"PRIu64".%03u\n"
						"_3proxy_%s_count{%s} %"PRIu64"\n",
						name, labels, msecs / 1000, (unsigned)(msecs % 1000),
						name, labels, count);
				}
				break;
			default:
				sprintf(buf,
					"_3proxy_%s{%s,direction=\"in\"} %"PRIu64"\n"
					"_3proxy_%s{%s,direction=\"out\"} %"PRIu64"\n",
					name, labels, srv->trafin64,
					name, labels, srv->trafout64);
				break;
		}
		printstr(pp, buf);
	}
}

/* The traffic counters, numbered and filtered as on the counters page. */
static void printcountermetric(struct printparam* pp, char *buf, struct clientparam *param, int limit){
	struct trafcount *cp;
	int num = 0;

	if(limit) printmetrichead(pp, buf, "counter_limit_bytes", "gauge", "Traffic limit of the counter");
	else printmetrichead(pp, buf, "counter_bytes", "gauge", "Traffic the counter has counted since it was last reset");
	for(cp = conf.trafcounter; cp; cp = cp->next, num++){
		if(!cp->ace) continue;
		if((param->srv->s_option || param->redirected) && !ACLmatches(cp->ace, param)) continue;
		if(cp->ace->action == NOCOUNTIN || cp->ace->action == NOCOUNTOUT || cp->ace->action == NOCOUNTALL) continue;
		sprintf(buf, "_3proxy_counter_%sbytes{counter=\"%d\",number=\"%u\",action=\"%s\",type=\"%s\"} %"PRIu64"\n",
			limit? "limit_" : "",
			num, cp->number, aceaction(cp->ace->action),
			*rotations[cp->type] == '/'? rotations[cp->type] + 1 : rotations[cp->type],
			limit? cp->traflim64 : cp->traf64);
		printstr(pp, buf);
	}
}

int op_admin_metrics(struct httpreq *r, const unsigned char *params)
{
	struct clientparam *param = r->param;
	struct printparam pp;
	char *buf;
	int i;

	buf = malloc(LINESIZE);
	if(!buf) return 1;

	pp.inbuf = 0;
	pp.cp = param;

	printstr(&pp, metrics);
	printmetrichead(&pp, buf, "build_info", "gauge", "Version of 3proxy, the value is always 1");
	i = sprintf(buf, "_3proxy_build_info{version=\"");
	i += printlabel(buf + i, (char *)conf.stringtable[3]);
	sprintf(buf + i, "\"} 1\n");
	printstr(&pp, buf);

	/* limited mode shows no services, as the services page */
	if(!param->srv->s_option){
		for(i = 0; srvmetrics[i].name; i++) printsrvmetric(&pp, buf, i);
	}
	if(conf.trafcounter){
		printcountermetric(&pp, buf, param, 0);
		printcountermetric(&pp, buf, param, 1);
	}

	printstr(&pp, NULL);
	free(buf);
	return 0;
}

#endif

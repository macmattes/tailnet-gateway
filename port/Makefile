PORTNAME=	tlsgw
DISTVERSION=	0.1.0
CATEGORIES=	www
MASTER_SITES=	LOCAL
DISTFILES=	${PORTNAME}-${DISTVERSION}.tar.gz

MAINTAINER=	maintainer@example.com
COMMENT=	Tailnet TLS gateway with Caddy and web config plane
LICENSE=	MIT

RUN_DEPENDS=	caddy:www/caddy

USES=		go
USE_RC_SUBR=	tlsgw tlsgw_proxy
USERS=		tlsgw
GROUPS=		tlsgw
SUB_FILES=	pkg-message

GO_ENV=		GO111MODULE=on GOPROXY=off

do-build:
	@${MKDIR} ${WRKDIR}/bin
	cd ${WRKSRC} && ${SETENVI} ${WRK_ENV} ${MAKE_ENV} ${GO_ENV} ${GO_CMD} build -o ${WRKDIR}/bin/tlsgw ./cmd/tlsgw

do-install:
	${INSTALL_PROGRAM} ${WRKDIR}/bin/tlsgw ${STAGEDIR}${PREFIX}/bin/tlsgw
	@${MKDIR} ${STAGEDIR}${PREFIX}/etc/tlsgw/services ${STAGEDIR}${PREFIX}/etc/tlsgw/generated ${STAGEDIR}${PREFIX}/etc/tlsgw/tls
	${INSTALL_DATA} ${FILESDIR}/Caddyfile ${STAGEDIR}${PREFIX}/etc/tlsgw/Caddyfile.sample
	${INSTALL_DATA} ${FILESDIR}/service.yaml.sample ${STAGEDIR}${PREFIX}/etc/tlsgw/services/example.yaml.sample
	@${MKDIR} ${STAGEDIR}/var/db/tlsgw

.include <bsd.port.mk>

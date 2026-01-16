package org.wso2.custom.identity.oauth2.token;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.oltu.oauth2.common.exception.OAuthSystemException;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.RequestParameter;
import org.wso2.carbon.identity.oauth2.token.JWTTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.handlers.claims.JWTAccessTokenClaimProvider;

import java.util.*;

/**
 * Custom token issuer that extends JWTTokenIssuer and adds additional claims to the JWT token and changes the
 * format of some claims.
 */
public class ExtendedJWTTokenIssuer extends JWTTokenIssuer {

    private static final String GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code";
    private static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";
    private static final String AUDIENCE = "aud";
    private Algorithm signatureAlgorithm = null;
    private static final String EXPIRY_TIME_PARAM = "expiry_time";

    private static final Log log = LogFactory.getLog(ExtendedJWTTokenIssuer.class);

    public ExtendedJWTTokenIssuer() throws IdentityOAuth2Exception {

        if (log.isDebugEnabled()) {
            log.debug("Extended JWT Access token builder is initiated");
        }

        OAuthServerConfiguration config = OAuthServerConfiguration.getInstance();

        // Map signature algorithm from identity.xml to nimbus format, this is a one time configuration.
        signatureAlgorithm = mapSignatureAlgorithm(config.getSignatureAlgorithm());
    }

    @Override
    public String accessToken(OAuthTokenReqMessageContext oAuthTokenReqMessageContext) throws OAuthSystemException {

        List<RequestParameter> requestParams =
                List.of(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO().getRequestParameters());
        Optional<RequestParameter> expiryTimeParam = requestParams.stream().filter(param ->
                EXPIRY_TIME_PARAM.equals(param.getKey()) && param.getValue()[0] != null).findFirst();

        if (expiryTimeParam.isPresent()) {
            try {
                long expiryTime = Long.parseLong(expiryTimeParam.get().getValue()[0]) * 1000;
                oAuthTokenReqMessageContext.setValidityPeriod(expiryTime);
                if (log.isDebugEnabled()) {
                    log.debug("Custom expiry time set to: " + expiryTime + " seconds");
                }
            } catch (NumberFormatException e) {
                log.warn("Invalid expiry time format: " + expiryTimeParam.get().getValue()[0]
                        + ". Using default validity period.");
            }
        }

        // Call the parent implementation to generate the access token
        return super.accessToken(oAuthTokenReqMessageContext);
    }
}
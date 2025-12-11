package org.wso2.custom.identity.oauth2.token;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserIdNotFoundException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.RequestParameter;
import org.wso2.carbon.identity.oauth2.token.JWTTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.handlers.claims.JWTAccessTokenClaimProvider;
import org.wso2.carbon.identity.role.v2.mgt.core.RoleManagementService;
import org.wso2.carbon.identity.role.v2.mgt.core.exception.IdentityRoleManagementException;
import org.wso2.carbon.identity.role.v2.mgt.core.model.RoleBasicInfo;
import org.wso2.carbon.user.api.UserRealm;
import org.wso2.carbon.user.api.UserStoreException;
import org.wso2.carbon.user.api.UserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;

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
    private static final String ROLES_ATTRIBUTE = "roles";
    private static final String CUSTOM_ACCOUNT_ID_ATTRIBUTE = "accountId";
    private static final String CUSTOM_AZP_ATTRIBUTE = "azp";
    private static final String CUSTOM_REALM_ACCESS_ATTRIBUTE = "realm_access";
    private static final String CUSTOM_RESOURCE_ACCESS_ATTRIBUTE = "resource_access";
    private static final String CUSTOM_APIM_ATTRIBUTE = "apim";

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
    protected String buildJWTToken(OAuthTokenReqMessageContext request) throws IdentityOAuth2Exception {

        // Set claims to jwt token.
        JWTClaimsSet jwtClaimsSet = createJWTClaimSet(null, request, request.getOauth2AccessTokenReqDTO()
                .getClientId());
        JWTClaimsSet.Builder jwtClaimsSetBuilder = new JWTClaimsSet.Builder(jwtClaimsSet);

        if (request.getScope() != null && Arrays.asList((request.getScope())).contains(AUDIENCE)) {
            jwtClaimsSetBuilder.audience(Arrays.asList(request.getScope()));
        }

        List<JWTAccessTokenClaimProvider> claimProviders = getJWTAccessTokenClaimProviders();
        for (JWTAccessTokenClaimProvider claimProvider : claimProviders) {
            Map<String, Object> additionalClaims = claimProvider.getAdditionalClaims(request);
            if (additionalClaims != null) {
                additionalClaims.forEach(jwtClaimsSetBuilder::claim);
            }
        }

        // -- BEGIN CUSTOM CODE --

        // Customize the token based on the grant type
        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = request.getOauth2AccessTokenReqDTO();
        String grantType = oAuth2AccessTokenReqDTO.getGrantType();

        if (grantType.equals(GRANT_TYPE_AUTHORIZATION_CODE) || grantType.equals(GRANT_TYPE_REFRESH_TOKEN)) {

            // Add application name as "azp" attribute in the token
            OAuthAppDO oAuthAppDO = (OAuthAppDO) request.getProperty("OAuthAppDO");
            if (oAuthAppDO != null && !StringUtils.isBlank(oAuthAppDO.getApplicationName())) {
                jwtClaimsSetBuilder.claim(CUSTOM_AZP_ATTRIBUTE, oAuthAppDO.getApplicationName());
            }

            // Add "accountId" attribute to the token by extracting it from the query params
            RequestParameter[] requestParametersArray = oAuth2AccessTokenReqDTO.getRequestParameters();
            for (RequestParameter requestParameter : requestParametersArray) {
                String propertyKey = requestParameter.getKey();

                // If "accountId" is sent as a query param, add it in the format "accountId": ["example"]
                if (CUSTOM_ACCOUNT_ID_ATTRIBUTE.equals(propertyKey)) {
                    jwtClaimsSetBuilder.claim(
                            CUSTOM_ACCOUNT_ID_ATTRIBUTE,
                            java.util.Collections.singletonList(requestParameter.getValue()[0])
                    );
                }
            }

            // Add user roles to the token in the required format

            // Get the application roles from the claim set
            List<String> applicationRolesSet = getRolesListFromClaimSet(jwtClaimsSet);

            if (!applicationRolesSet.isEmpty()) {
                // Build nested realm_access structure
                Map<String, Object> realmAccess = new HashMap<>();
                realmAccess.put(ROLES_ATTRIBUTE, applicationRolesSet);
                // Add the "realm_access" claim to the JWT
                jwtClaimsSetBuilder.claim(CUSTOM_REALM_ACCESS_ATTRIBUTE, realmAccess);
            }

            // Get the organization roles from the roles v2 service
            List<String> organizationRolesList = getOrganizationRolesOfUser(request);

            if (!organizationRolesList.isEmpty()) {
                // Build nested resource_access structure
                Map<String, Object> apimAccess = new HashMap<>();
                apimAccess.put(ROLES_ATTRIBUTE, organizationRolesList);
                Map<String, Object> resourceAccess = new HashMap<>();
                resourceAccess.put(CUSTOM_APIM_ATTRIBUTE, apimAccess);
                // Add the "resource_access" claim to the JWT
                jwtClaimsSetBuilder.claim(CUSTOM_RESOURCE_ACCESS_ATTRIBUTE, resourceAccess);
            }

            // Remove original 'roles' claim from the JWT token
            jwtClaimsSetBuilder.claim(ROLES_ATTRIBUTE, null);
        }

        // -- END OF CUSTOM CODE --

        jwtClaimsSet = jwtClaimsSetBuilder.build();

        if (JWSAlgorithm.NONE.getName().equals(signatureAlgorithm.getName())) {
            return new PlainJWT(jwtClaimsSet).serialize();
        }

        request.setJWTID(jwtClaimsSet.getJWTID());
        return signJWT(jwtClaimsSet, request, null);
    }

    private static List<JWTAccessTokenClaimProvider> getJWTAccessTokenClaimProviders() {

        return OAuth2ServiceComponentHolder.getInstance().getJWTAccessTokenClaimProviders();
    }

    private List<String> getRolesListFromClaimSet(JWTClaimsSet jwtClaimsSet) {

        Object roleClaimObject = jwtClaimsSet.getClaim(ROLES_ATTRIBUTE);
        List<String> rolesList = new ArrayList<>();
        if (roleClaimObject != null) {
            if (roleClaimObject instanceof List<?>) {
                // If there are multiple roles, add them all
                for (Object item : (List<?>) roleClaimObject) {
                    if (item instanceof String) {
                        rolesList.add((String) item);
                    }
                }
            } else if (roleClaimObject instanceof String) {
                // If there is only one role, add them to the list
                rolesList.add((String) roleClaimObject);
            }
        }

        return rolesList;
    }

    private List<String> getOrganizationRolesOfUser(OAuthTokenReqMessageContext request) throws IdentityOAuth2Exception {

        AuthenticatedUser authenticatedUser = request.getAuthorizedUser();
        if (authenticatedUser == null) {
            throw new IdentityOAuth2Exception("Authenticated user is null for the request.");
        }

        RoleManagementService roleV2Service = (RoleManagementService) PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .getOSGiService(RoleManagementService.class, null);

        try {
            List<RoleBasicInfo> rolesListWithInfo =
                    roleV2Service.getRoleListOfUser(authenticatedUser.getUserId(), authenticatedUser.getTenantDomain());
            List<String> roles = new ArrayList<>();
            for (RoleBasicInfo roleBasicInfo : rolesListWithInfo) {
                if ("organization".equals(roleBasicInfo.getAudience())) {
                    roles.add(roleBasicInfo.getName());
                }
            }
            return roles;
        } catch (IdentityRoleManagementException | UserIdNotFoundException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error while retrieving user roles " + e);
            }

            return new ArrayList<>();
        }
    }
}
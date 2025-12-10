# Custom JWT Token Issuer for WSO2 Identity Server

This is a sample custom JWT Token Issuer implementation for WSO2 Identity Server that is tested with WSO2 IS 7.2

A custom JWT Token Issuer can be used to add additional/remove/modify the JWT tokens issued for different grant types such as authorization_code, refresh_token etc. by WSO2 Identity Server. It extends the JWTTokenIssuer class from https://github.com/wso2-extensions/identity-inbound-auth-oauth/blob/master/components/org.wso2.carbon.identity.oauth/src/main/java/org/wso2/carbon/identity/oauth2/token/JWTTokenIssuer.java.

This example overrides the buildJWTToken(OAuthTokenReqMessageContext request) method and does below customizations to the JWT tokes issued for authorization_code and refresh_token grant types.

- Adds a new claim 'azp' to the JWT token and sets the application name as the value
- If a query param 'accountId' presents in the token request, sets it as a claim in the JWT token
- Changes the format that the 'roles' claim is presented in the JWT token to a custom format

This example only overrides the below method. You may override other methods in the JWTTokenIssuer accordingly to support the specific requirement you have.

```
    @Override
    protected String buildJWTToken(OAuthTokenReqMessageContext request) throws IdentityOAuth2Exception {
    
        // Your custom logic that modifies the JWT tokens issued
    }
```

## Try Out Instructions

Follow these steps to deploy and configure the custom token issuer:

### Step 1: Build the Project

Build the project to generate the artifact:

```bash
mvn clean install
```

This will generate the JAR file: `target/org.wso2.custom.identity.oauth2.token-1.0.jar`

### Step 2: Deploy the Artifact

Copy the generated JAR file to the <IS_HOME>/repository/components/lib/ folder:

```bash
cp target/org.wso2.custom.identity.oauth2.token-1.0.jar <IS_HOME>/repository/components/lib/
```

### Step 3: Add the configurations

Add the below configuration to the deployment.toml

```
[oauth.extensions.token_types.token_type]
name="JWT"
issuer="org.wso2.custom.identity.oauth2.token.ExtendedJWTTokenIssuer"
```

### Step 6: Restart the Server

Restart the WSO2 Identity Server.

---

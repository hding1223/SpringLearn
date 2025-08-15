package com.example.okta.pkce;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.awt.*;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.StringJoiner;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

public class OktaPkceApp {

	private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
	private static final SecureRandom SECURE_RANDOM = new SecureRandom();

	public static void main(String[] args) throws Exception {
		String issuer = envOrSystem("OKTA_ISSUER", null);
		String domain = envOrSystem("OKTA_DOMAIN", null);
		String clientId = envOrSystem("OKTA_CLIENT_ID", null);
		String scopes = envOrSystem("OKTA_SCOPES", "openid profile email offline_access");

		if (issuer == null) {
			if (domain == null) {
				fail("You must set either OKTA_ISSUER (e.g. https://dev-123456.okta.com/oauth2/default) or OKTA_DOMAIN (e.g. dev-123456.okta.com)");
			} else {
				issuer = "https://" + domain + "/oauth2/default";
			}
		}
		if (clientId == null) {
			fail("Environment variable OKTA_CLIENT_ID is required");
		}

		String authorizationEndpoint = issuerWithNoTrailingSlash(issuer) + "/v1/authorize";
		String tokenEndpoint = issuerWithNoTrailingSlash(issuer) + "/v1/token";
		String userInfoEndpoint = issuerWithNoTrailingSlash(issuer) + "/v1/userinfo";

		System.out.println("Using issuer: " + issuer);
		System.out.println("Authorization endpoint: " + authorizationEndpoint);
		System.out.println("Token endpoint: " + tokenEndpoint);

		int localPort = Integer.parseInt(envOrSystem("APP_PORT", "8765"));
		String redirectPath = "/callback";
		HttpServer httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", localPort), 0);
		String redirectUri = "http://127.0.0.1:" + localPort + redirectPath;

		// PKCE: generate verifier and challenge
		String codeVerifier = generateCodeVerifier();
		String codeChallenge = generateCodeChallenge(codeVerifier);
		String state = randomUrlSafeString(32);
		String nonce = randomUrlSafeString(32);

		// Build authorization URL
		Map<String, String> authParams = new LinkedHashMap<>();
		authParams.put("client_id", clientId);
		authParams.put("response_type", "code");
		authParams.put("scope", scopes);
		authParams.put("redirect_uri", redirectUri);
		authParams.put("state", state);
		authParams.put("nonce", nonce);
		authParams.put("code_challenge", codeChallenge);
		authParams.put("code_challenge_method", "S256");
		String authorizationUrl = authorizationEndpoint + "?" + toFormUrlEncoded(authParams);

		// Prepare callback handler
		CountDownLatch callbackReceived = new CountDownLatch(1);
		AuthResultHolder authResult = new AuthResultHolder();
		httpServer.createContext(redirectPath, new CallbackHandler(state, callbackReceived, authResult));
		httpServer.setExecutor(null);
		httpServer.start();

		System.out.println();
		System.out.println("Open the following URL in your browser to authenticate:");
		System.out.println(authorizationUrl);
		tryOpenInBrowser(authorizationUrl);

		boolean received = callbackReceived.await(180, TimeUnit.SECONDS);
		httpServer.stop(0);
		if (!received) {
			fail("Did not receive authorization code within timeout");
		}
		if (authResult.error != null) {
			fail("Authorization failed: " + authResult.error);
		}

		if (!Objects.equals(state, authResult.state)) {
			fail("State mismatch");
		}

		System.out.println("\nAuthorization code received. Exchanging for tokens...");
		HttpClient httpClient = HttpClient.newBuilder()
				.connectTimeout(Duration.ofSeconds(20))
				.build();

		Map<String, String> tokenForm = new LinkedHashMap<>();
		tokenForm.put("grant_type", "authorization_code");
		tokenForm.put("code", authResult.code);
		tokenForm.put("redirect_uri", redirectUri);
		tokenForm.put("client_id", clientId);
		tokenForm.put("code_verifier", codeVerifier);

		HttpRequest tokenRequest = HttpRequest.newBuilder()
				.uri(URI.create(tokenEndpoint))
				.header("Content-Type", "application/x-www-form-urlencoded")
				.timeout(Duration.ofSeconds(30))
				.POST(HttpRequest.BodyPublishers.ofString(toFormUrlEncoded(tokenForm)))
				.build();

		HttpResponse<String> tokenResponse = httpClient.send(tokenRequest, HttpResponse.BodyHandlers.ofString());
		if (tokenResponse.statusCode() != 200) {
			System.err.println("Token endpoint returned status " + tokenResponse.statusCode() + ":\n" + tokenResponse.body());
			fail("Token exchange failed");
		}

		JsonNode tokenJson = OBJECT_MAPPER.readTree(tokenResponse.body());
		String accessToken = getText(tokenJson, "access_token");
		String refreshToken = getText(tokenJson, "refresh_token");
		String idToken = getText(tokenJson, "id_token");

		System.out.println("\nAccess Token:\n" + accessToken);
		if (refreshToken != null) {
			System.out.println("\nRefresh Token:\n" + refreshToken);
		}
		if (idToken != null) {
			System.out.println("\nID Token:\n" + idToken);
		}

		// Optional: call userinfo
		System.out.println("\nCalling userinfo endpoint...");
		HttpRequest userInfoRequest = HttpRequest.newBuilder()
				.uri(URI.create(userInfoEndpoint))
				.header("Authorization", "Bearer " + accessToken)
				.timeout(Duration.ofSeconds(15))
				.GET()
				.build();
		HttpResponse<String> userInfoResponse = httpClient.send(userInfoRequest, HttpResponse.BodyHandlers.ofString());
		if (userInfoResponse.statusCode() == 200) {
			System.out.println("UserInfo:\n" + userInfoResponse.body());
		} else {
			System.out.println("UserInfo request failed with status " + userInfoResponse.statusCode() + ":\n" + userInfoResponse.body());
		}

		// Optional: demonstrate refresh token if present
		if (refreshToken != null && !refreshToken.isBlank()) {
			System.out.println("\nRefreshing access token using refresh_token...");
			Map<String, String> refreshForm = new LinkedHashMap<>();
			refreshForm.put("grant_type", "refresh_token");
			refreshForm.put("refresh_token", refreshToken);
			refreshForm.put("client_id", clientId);

			HttpRequest refreshRequest = HttpRequest.newBuilder()
					.uri(URI.create(tokenEndpoint))
					.header("Content-Type", "application/x-www-form-urlencoded")
					.timeout(Duration.ofSeconds(30))
					.POST(HttpRequest.BodyPublishers.ofString(toFormUrlEncoded(refreshForm)))
					.build();

			HttpResponse<String> refreshResponse = httpClient.send(refreshRequest, HttpResponse.BodyHandlers.ofString());
			if (refreshResponse.statusCode() == 200) {
				JsonNode refreshedJson = OBJECT_MAPPER.readTree(refreshResponse.body());
				String newAccessToken = getText(refreshedJson, "access_token");
				System.out.println("New Access Token:\n" + newAccessToken);
			} else {
				System.out.println("Refresh request failed with status " + refreshResponse.statusCode() + ":\n" + refreshResponse.body());
			}
		}

		System.out.println("\nDone.");
	}

	private static String envOrSystem(String key, String defaultValue) {
		String v = System.getenv(key);
		if (v == null || v.isBlank()) {
			v = System.getProperty(key);
		}
		return (v == null || v.isBlank()) ? defaultValue : v;
	}

	private static String issuerWithNoTrailingSlash(String issuer) {
		if (issuer.endsWith("/")) {
			return issuer.substring(0, issuer.length() - 1);
		}
		return issuer;
	}

	private static String toFormUrlEncoded(Map<String, String> params) {
		StringJoiner joiner = new StringJoiner("&");
		for (Map.Entry<String, String> entry : params.entrySet()) {
			joiner.add(urlEncode(entry.getKey()) + "=" + urlEncode(entry.getValue()));
		}
		return joiner.toString();
	}

	private static String urlEncode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

	private static String generateCodeVerifier() {
		byte[] random = new byte[64];
		SECURE_RANDOM.nextBytes(random);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
	}

	private static String generateCodeChallenge(String codeVerifier) {
		try {
			MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
			byte[] digest = sha256.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
			return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 not supported", e);
		}
	}

	private static String randomUrlSafeString(int numBytes) {
		byte[] bytes = new byte[numBytes];
		SECURE_RANDOM.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static String getText(JsonNode node, String field) {
		JsonNode v = node.get(field);
		return v == null || v.isNull() ? null : v.asText();
	}

	private static void tryOpenInBrowser(String url) {
		try {
			if (Desktop.isDesktopSupported()) {
				Desktop desktop = Desktop.getDesktop();
				if (desktop.isSupported(Desktop.Action.BROWSE)) {
					desktop.browse(URI.create(url));
				}
			}
		} catch (Exception ignored) {
			// best-effort only
		}
	}

	private static void fail(String message) {
		System.err.println(message);
		System.exit(1);
	}

	private static final class AuthResultHolder {
		String code;
		String state;
		String error;
	}

	private static final class CallbackHandler implements HttpHandler {
		private final String expectedState;
		private final CountDownLatch latch;
		private final AuthResultHolder holder;

		CallbackHandler(String expectedState, CountDownLatch latch, AuthResultHolder holder) {
			this.expectedState = expectedState;
			this.latch = latch;
			this.holder = holder;
		}

		@Override
		public void handle(HttpExchange exchange) throws IOException {
			try {
				if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
					sendResponse(exchange, 405, "Method Not Allowed");
					return;
				}

				Map<String, String> params = QueryString.parse(exchange.getRequestURI().getRawQuery());
				holder.error = params.get("error");
				holder.code = params.get("code");
				holder.state = params.get("state");

				if (holder.error != null) {
					sendResponse(exchange, 400, "Login error: " + holder.error);
					return;
				}
				if (holder.code == null || holder.state == null) {
					sendResponse(exchange, 400, "Missing code/state in callback");
					return;
				}
				if (!Objects.equals(expectedState, holder.state)) {
					sendResponse(exchange, 400, "State mismatch");
					return;
				}

				sendResponse(exchange, 200, "Login successful. You can close this window and return to the app.");
			} finally {
				latch.countDown();
			}
		}

		private void sendResponse(HttpExchange exchange, int status, String message) throws IOException {
			byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "text/plain; charset=utf-8");
			exchange.sendResponseHeaders(status, bytes.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(bytes);
			}
		}
	}

	private static final class QueryString {
		static Map<String, String> parse(String rawQuery) {
			Map<String, String> map = new LinkedHashMap<>();
			if (rawQuery == null || rawQuery.isBlank()) {
				return map;
			}
			String[] pairs = rawQuery.split("&");
			for (String p : pairs) {
				int idx = p.indexOf('=');
				if (idx > 0) {
					String k = urlDecode(p.substring(0, idx));
					String v = urlDecode(p.substring(idx + 1));
					map.put(k, v);
				} else if (!p.isEmpty()) {
					map.put(urlDecode(p), "");
				}
			}
			return map;
		}

		private static String urlDecode(String s) {
			return java.net.URLDecoder.decode(s, StandardCharsets.UTF_8);
		}
	}
}
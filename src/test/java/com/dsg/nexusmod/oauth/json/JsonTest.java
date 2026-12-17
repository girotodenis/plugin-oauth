package com.dsg.nexusmod.oauth.json;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;

import org.junit.jupiter.api.Test;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonBoolean;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonNumber;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonString;
import com.dsg.nexusmod.json.JsonValue;

class JsonTest {

	@Test
	void parsesPrimitives() {
		assertEquals("hello", ((JsonString) Json.parse("\"hello\"")).value());
		assertEquals(new BigDecimal("42"), ((JsonNumber) Json.parse("42")).value());
		assertEquals(new BigDecimal("-3.5e2"), ((JsonNumber) Json.parse("-3.5e2")).value());
		assertEquals(new BigDecimal("0"), ((JsonNumber) Json.parse("0")).value());
		assertTrue(((JsonBoolean) Json.parse("true")).value());
		assertEquals(false, ((JsonBoolean) Json.parse("false")).value());
		assertInstanceOf(JsonNull.class, Json.parse("null"));
	}

	@Test
	void parsesArraysAndNestedObjects() {
		JsonValue value = Json.parse("""
				{
				  "name": "app",
				  "scopes": ["openid", "profile"],
				  "nested": {"count": 2, "active": true, "missing": null}
				}
				""");
		JsonObject object = assertInstanceOf(JsonObject.class, value);
		assertEquals("app", object.getString("name").orElseThrow());
		JsonArray scopes = object.getArray("scopes").orElseThrow();
		assertEquals(2, scopes.size());
		assertEquals("openid", ((JsonString) scopes.get(0)).value());
		JsonObject nested = object.getObject("nested").orElseThrow();
		assertEquals(new BigDecimal("2"), nested.getNumber("count").orElseThrow());
		assertEquals(true, nested.getBoolean("active").orElseThrow());
		assertTrue(nested.get("missing") instanceof JsonNull);
	}

	@Test
	void roundTripsEscapesAndUnicode() {
		String tricky = "linha 1\nlinha 2\t\"aspas\"\\barra/\u0001\u00e7\u2603\ud83d\ude00";
		JsonObject object = JsonObject.builder()
				.put("text", tricky)
				.put("array", JsonArray.of(new JsonString("a"), new JsonNumber(new BigDecimal("1.25")),
						JsonNull.INSTANCE, new JsonBoolean(false)))
				.put("nested", JsonObject.builder().put("flag", true).put("empty", "").build())
				.build();

		String written = Json.write(object);
		JsonValue parsed = Json.parse(written);

		assertEquals(object, parsed);
		assertEquals(tricky, ((JsonObject) parsed).getString("text").orElseThrow());
		assertTrue(written.contains("\\n"));
		assertTrue(written.contains("\\\""));
		assertTrue(written.contains("\\u0001"));
	}

	@Test
	void writesScalars() {
		assertEquals("\"a\\b\"".replace("\\", "\\\\"), Json.write(new JsonString("a\\b")));
		assertEquals("true", Json.write(new JsonBoolean(true)));
		assertEquals("false", Json.write(new JsonBoolean(false)));
		assertEquals("null", Json.write(JsonNull.INSTANCE));
		assertEquals("12.5", Json.write(new JsonNumber(new BigDecimal("12.5"))));
		assertEquals("[]", Json.write(JsonArray.of()));
		assertEquals("{}", Json.write(JsonObject.empty()));
	}

	@Test
	void rejectsInvalidJson() {
		assertThrows(IllegalArgumentException.class, () -> Json.parse(null));
		assertThrows(IllegalArgumentException.class, () -> Json.parse(""));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("   "));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("{"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":}"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1,}"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("[1,2"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("[1,]"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("\"sem fim"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("\"escape inválido \\x\""));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("\"\\u12\""));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("\"controle\ncru\""));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("01"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("1."));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("1e"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("tru"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("{} extra"));
		assertThrows(IllegalArgumentException.class, () -> Json.parse("{'a':1}"));
	}
}

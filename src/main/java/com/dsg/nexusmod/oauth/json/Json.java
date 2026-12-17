package com.dsg.nexusmod.oauth.json;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;

import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonBoolean;
import com.dsg.nexusmod.json.JsonNull;
import com.dsg.nexusmod.json.JsonNumber;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonString;
import com.dsg.nexusmod.json.JsonValue;

/**
 * Parser e escritor textual mínimo para o modelo JSON imutável do
 * {@code nexusmod-api} ({@code com.dsg.nexusmod.json.*}).
 *
 * <p>Usado apenas nos limites inevitáveis (HTTP do Keycloak, JWT e arquivo de
 * sessão); dentro do plugin o tráfego permanece em {@link JsonObject} e
 * {@link JsonArray}.</p>
 */
public final class Json {

	private Json() {
	}

	/**
	 * Interpreta um texto JSON.
	 *
	 * @param text texto JSON
	 * @return valor JSON correspondente
	 * @throws IllegalArgumentException se o texto for nulo ou JSON inválido
	 */
	public static JsonValue parse(String text) {
		if (text == null) {
			throw new IllegalArgumentException("JSON não pode ser nulo");
		}
		Parser parser = new Parser(text);
		parser.skipWhitespace();
		JsonValue value = parser.parseValue();
		parser.skipWhitespace();
		if (!parser.atEnd()) {
			throw parser.error("conteúdo inesperado após o valor");
		}
		return value;
	}

	/**
	 * Serializa um valor JSON para texto.
	 *
	 * @param value valor JSON
	 * @return representação textual
	 * @throws IllegalArgumentException se o valor for nulo
	 */
	public static String write(JsonValue value) {
		if (value == null) {
			throw new IllegalArgumentException("valor JSON não pode ser nulo");
		}
		StringBuilder out = new StringBuilder();
		writeValue(value, out);
		return out.toString();
	}

	private static void writeValue(JsonValue value, StringBuilder out) {
		switch (value) {
			case JsonObject object -> writeObject(object, out);
			case JsonArray array -> {
				out.append('[');
				for (int i = 0; i < array.size(); i++) {
					if (i > 0) {
						out.append(',');
					}
					writeValue(array.get(i), out);
				}
				out.append(']');
			}
			case JsonString string -> writeString(string.value(), out);
			case JsonNumber number -> out.append(number.value().toPlainString());
			case JsonBoolean bool -> out.append(bool.value());
			case JsonNull ignored -> out.append("null");
		}
	}

	private static void writeObject(JsonObject object, StringBuilder out) {
		out.append('{');
		boolean first = true;
		for (String key : object.keys()) {
			if (!first) {
				out.append(',');
			}
			first = false;
			writeString(key, out);
			out.append(':');
			writeValue(object.get(key), out);
		}
		out.append('}');
	}

	private static void writeString(String value, StringBuilder out) {
		out.append('"');
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			switch (c) {
				case '"' -> out.append("\\\"");
				case '\\' -> out.append("\\\\");
				case '\b' -> out.append("\\b");
				case '\f' -> out.append("\\f");
				case '\n' -> out.append("\\n");
				case '\r' -> out.append("\\r");
				case '\t' -> out.append("\\t");
				default -> {
					if (c < 0x20) {
						out.append(String.format("\\u%04x", (int) c));
					} else {
						out.append(c);
					}
				}
			}
		}
		out.append('"');
	}

	private static final class Parser {

		private final String text;
		private int pos;

		private Parser(String text) {
			this.text = text;
		}

		private boolean atEnd() {
			return pos >= text.length();
		}

		private void skipWhitespace() {
			while (!atEnd()) {
				char c = text.charAt(pos);
				if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
					pos++;
				} else {
					break;
				}
			}
		}

		private JsonValue parseValue() {
			if (atEnd()) {
				throw error("valor esperado");
			}
			char c = text.charAt(pos);
			return switch (c) {
				case '{' -> parseObject();
				case '[' -> parseArray();
				case '"' -> new JsonString(parseString());
				case 't' -> parseLiteral("true", new JsonBoolean(true));
				case 'f' -> parseLiteral("false", new JsonBoolean(false));
				case 'n' -> parseLiteral("null", JsonNull.INSTANCE);
				default -> {
					if (c == '-' || (c >= '0' && c <= '9')) {
						yield parseNumber();
					}
					throw error("caractere inesperado '" + c + "'");
				}
			};
		}

		private JsonValue parseLiteral(String literal, JsonValue value) {
			if (!text.startsWith(literal, pos)) {
				throw error("literal inválido");
			}
			pos += literal.length();
			return value;
		}

		private JsonObject parseObject() {
			pos++;
			JsonObject.Builder builder = JsonObject.builder();
			skipWhitespace();
			if (peek('}')) {
				pos++;
				return builder.build();
			}
			while (true) {
				skipWhitespace();
				if (!peek('"')) {
					throw error("chave de objeto deve ser uma string");
				}
				String key = parseString();
				skipWhitespace();
				expect(':');
				skipWhitespace();
				JsonValue value = parseValue();
				builder.put(key, value);
				skipWhitespace();
				if (peek('}')) {
					pos++;
					return builder.build();
				}
				expect(',');
			}
		}

		private JsonArray parseArray() {
			pos++;
			List<JsonValue> values = new ArrayList<>();
			skipWhitespace();
			if (peek(']')) {
				pos++;
				return JsonArray.of();
			}
			while (true) {
				skipWhitespace();
				values.add(parseValue());
				skipWhitespace();
				if (peek(']')) {
					pos++;
					return JsonArray.of(values.toArray(JsonValue[]::new));
				}
				expect(',');
			}
		}

		private String parseString() {
			expect('"');
			StringBuilder out = new StringBuilder();
			while (true) {
				if (atEnd()) {
					throw error("string não terminada");
				}
				char c = text.charAt(pos++);
				if (c == '"') {
					return out.toString();
				}
				if (c == '\\') {
					if (atEnd()) {
						throw error("escape incompleto");
					}
					char escape = text.charAt(pos++);
					switch (escape) {
						case '"' -> out.append('"');
						case '\\' -> out.append('\\');
						case '/' -> out.append('/');
						case 'b' -> out.append('\b');
						case 'f' -> out.append('\f');
						case 'n' -> out.append('\n');
						case 'r' -> out.append('\r');
						case 't' -> out.append('\t');
						case 'u' -> {
							if (pos + 4 > text.length()) {
								throw error("escape unicode incompleto");
							}
							String hex = text.substring(pos, pos + 4);
							try {
								out.append((char) Integer.parseInt(hex, 16));
							} catch (NumberFormatException e) {
								throw error("escape unicode inválido: \\u" + hex);
							}
							pos += 4;
						}
						default -> throw error("escape inválido: \\" + escape);
					}
				} else if (c < 0x20) {
					throw error("caractere de controle não escapado em string");
				} else {
					out.append(c);
				}
			}
		}

		private JsonNumber parseNumber() {
			int start = pos;
			if (peek('-')) {
				pos++;
			}
			if (atEnd()) {
				throw error("número incompleto");
			}
			char first = text.charAt(pos);
			if (first == '0') {
				pos++;
				if (!atEnd() && isDigit(text.charAt(pos))) {
					throw error("zero à esquerda em número");
				}
			} else if (first >= '1' && first <= '9') {
				while (!atEnd() && isDigit(text.charAt(pos))) {
					pos++;
				}
			} else {
				throw error("número inválido");
			}
			if (!atEnd() && text.charAt(pos) == '.') {
				pos++;
				int fractionStart = pos;
				while (!atEnd() && isDigit(text.charAt(pos))) {
					pos++;
				}
				if (pos == fractionStart) {
					throw error("parte fracionária ausente");
				}
			}
			if (!atEnd() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
				pos++;
				if (!atEnd() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
					pos++;
				}
				int exponentStart = pos;
				while (!atEnd() && isDigit(text.charAt(pos))) {
					pos++;
				}
				if (pos == exponentStart) {
					throw error("expoente ausente");
				}
			}
			String raw = text.substring(start, pos);
			try {
				return new JsonNumber(new BigDecimal(raw));
			} catch (NumberFormatException e) {
				throw error("número inválido: " + raw);
			}
		}

		private boolean isDigit(char c) {
			return c >= '0' && c <= '9';
		}

		private boolean peek(char expected) {
			return !atEnd() && text.charAt(pos) == expected;
		}

		private void expect(char expected) {
			if (!peek(expected)) {
				throw error("esperado '" + expected + "'");
			}
			pos++;
		}

		private IllegalArgumentException error(String message) {
			return new IllegalArgumentException("JSON inválido na posição " + pos + ": " + message);
		}
	}
}

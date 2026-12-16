use crate::error::{err, Result};

/// Run the small subset of Lua the script command accepts.
/// `return command("...")` and `local name = command("...")` call `command`.
pub fn run(source: &str, mut command: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let tokens = tokenize(source)?;
    let mut index = 0;
    let mut env: Vec<(String, String)> = Vec::new();
    let mut returned = None;
    while index < tokens.len() {
        match tokens[index].as_str() {
            "return" => {
                index += 1;
                let (value, next) = eval(&tokens, index, &env, &mut command)?;
                returned = Some(value);
                index = next;
            }
            "local" => {
                index += 1;
                let name = tokens.get(index).cloned().ok_or_else(|| err("local needs a name"))?;
                if !is_name(&name) {
                    return Err(err("local needs a name"));
                }
                index += 1;
                if tokens.get(index).map(String::as_str) != Some("=") {
                    return Err(err("local needs ="));
                }
                index += 1;
                let (value, next) = eval(&tokens, index, &env, &mut command)?;
                env.push((name, value));
                index = next;
            }
            other => return Err(err(format!("lua cannot run {other}"))),
        }
    }
    returned.ok_or_else(|| err("lua script did not return"))
}

fn eval(
    tokens: &[String],
    index: usize,
    env: &[(String, String)],
    command: &mut impl FnMut(&str) -> Result<String>,
) -> Result<(String, usize)> {
    let word = tokens.get(index).ok_or_else(|| err("lua expression is missing"))?;
    if let Some(text) = word.strip_prefix('"') {
        return Ok((text.to_string(), index + 1));
    }
    if tokens.get(index + 1).map(String::as_str) == Some("(") {
        if word != "command" {
            return Err(err(format!("lua has no function {word}")));
        }
        let (args, next) = call_args(tokens, index + 2, env, command)?;
        let line = args.first().ok_or_else(|| err("command() needs a string"))?;
        return Ok((command(line)?, next));
    }
    env.iter()
        .rev()
        .find(|(name, _)| name == word)
        .map(|(_, value)| (value.clone(), index + 1))
        .ok_or_else(|| err(format!("lua name {word} is not set")))
}

fn call_args(
    tokens: &[String],
    mut index: usize,
    env: &[(String, String)],
    command: &mut impl FnMut(&str) -> Result<String>,
) -> Result<(Vec<String>, usize)> {
    let mut args = Vec::new();
    if tokens.get(index).map(String::as_str) == Some(")") {
        return Ok((args, index + 1));
    }
    loop {
        let (value, next) = eval(tokens, index, env, command)?;
        args.push(value);
        index = next;
        match tokens.get(index).map(String::as_str) {
            Some(",") => index += 1,
            Some(")") => return Ok((args, index + 1)),
            _ => return Err(err("lua call is not closed")),
        }
    }
}

fn tokenize(source: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let chars: Vec<char> = source.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        if c.is_whitespace() {
            index += 1;
            continue;
        }
        if c == '"' {
            index += 1;
            let mut text = String::new();
            while index < chars.len() && chars[index] != '"' {
                text.push(chars[index]);
                index += 1;
            }
            if index >= chars.len() {
                return Err(err("lua string is not closed"));
            }
            index += 1;
            out.push(format!("\"{text}"));
            continue;
        }
        if c == '(' || c == ')' || c == '=' || c == ',' {
            out.push(c.to_string());
            index += 1;
            continue;
        }
        if is_name_char(c) {
            let start = index;
            index += 1;
            while index < chars.len() && is_name_char(chars[index]) {
                index += 1;
            }
            out.push(chars[start..index].iter().collect());
            continue;
        }
        return Err(err(format!("lua cannot read {c}")));
    }
    Ok(out)
}

fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if is_name_char(c) && !c.is_ascii_digit() => chars.all(is_name_char),
        _ => false,
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_calls_the_function_it_names() {
        let one = run("return command(\"eval 2+2\")", |line| Ok(format!("ran {line}"))).unwrap();
        assert_eq!(one, "ran eval 2+2");
        let two = run("local x = command(\"regs\")\nreturn x", |line| Ok(format!("ran {line}"))).unwrap();
        assert_eq!(two, "ran regs");
        let err = run("return command(\"eval 2+2\")", |_| Err(err("no"))).unwrap_err();
        assert!(err.to_string().contains("no"), "{err}");
    }
}

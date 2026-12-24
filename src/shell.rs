//! Parses shell command lines to find the real binary names they need,
//! so `minit` can source everything it runs from its own cache.
use tree_sitter::{Parser, TreeCursor};

/// Extract the top-level command names used by a shell snippet
/// (e.g. `make && make install`, `./configure --prefix=$PREFIX`,
/// `pkg-config ... | sed ...`) via the tree-sitter bash grammar.
pub fn command_names(script: &str) -> Vec<String> {
	let mut parser = Parser::new();
	if parser
		.set_language(&tree_sitter_bash::LANGUAGE.into())
		.is_err()
	{
		return vec![];
	}
	let Some(tree) = parser.parse(script, None) else {
		return vec![];
	};
	let mut names = vec![];
	let src = script.as_bytes();
	let mut cursor = tree.walk();
	preorder(&mut cursor, src, &mut names);
	names.sort();
	names.dedup();
	names
}

fn preorder(cursor: &mut TreeCursor, src: &[u8], out: &mut Vec<String>) {
	loop {
		let node = cursor.node();
		if node.kind() == "command_name" {
			if let Ok(text) = node.utf8_text(src) {
				// `command_name` is just the word, but be defensive.
				let cmd = text.split_whitespace().next().unwrap_or("");
				let cmd = cmd.trim_start_matches("./");
				if !cmd.is_empty() && cmd != "comment" {
					out.push(cmd.to_string());
				}
			}
		}
		if cursor.goto_first_child() {
			preorder(cursor, src, out);
			cursor.goto_parent();
		}
		if !cursor.goto_next_sibling() {
			break;
		}
	}
}

#[cfg(test)]
mod tests {
	use super::command_names;

	#[test]
	fn finds_commands() {
		let cmds = command_names("./configure --prefix=/x && make -j2 && make install");
		assert_eq!(cmds, vec!["configure", "make"]);
	}
}

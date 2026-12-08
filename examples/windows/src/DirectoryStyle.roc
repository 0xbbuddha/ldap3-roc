import pf.Win

## "Directory": cool slate surfaces with a deep teal accent that follow the
## Windows light or dark mode, on a 4/8/12/16/24 DIP scale. Cards are
## rounded Elevated panels on the window ground. The accent stays on what
## carries state: the default buttons, the selected rows, and the header.
## Every colour, spacing and shader parameter the app uses is here.
DirectoryStyle := {
	window_size : { width : U32, height : U32 } ?? { width: 1120, height: 760 },
	page : Win.Ui.StackProps ?? { padding: 20, spacing: 16 },
	header_row : Win.Ui.StackProps ?? { spacing: 12, align: Center },
	header_text : Win.Ui.StackProps ?? { spacing: 2 },
	title : Win.Ui.TextProps ?? { style: Title },
	subtitle : Win.Ui.TextProps ?? { tone: SecondaryText },
	art : { width : U32, height : U32 } ?? { width: 40, height: 40 },
	appearance_slot : Win.Ui.PanelProps ?? { surface: Transparent, width: Fixed(180), padding: 0 },
	columns : Win.Ui.StackProps ?? { spacing: 16, stack_below: 820, align: Stretch },
	connection_card : Win.Ui.PanelProps ?? { surface: Elevated, border: Subtle, width: Fixed(340), padding: Axes({ x: 20, y: 16 }), radius: 8 },
	search_card : Win.Ui.PanelProps ?? { surface: Elevated, border: Subtle, width: Fill, height: Fill, padding: Axes({ x: 20, y: 16 }), radius: 8 },
	card_content : Win.Ui.StackProps ?? { spacing: 12 },
	section : Win.Ui.TextProps ?? { style: Subtitle },
	hint : Win.Ui.TextProps ?? { style: Caption, tone: SecondaryText },
	actions : Win.Ui.StackProps ?? { spacing: 8, align: Center },
	query_row : Win.Ui.StackProps ?? { spacing: 8, stack_below: 520, align: End },
	results : Win.Ui.SplitPaneProps ?? { orientation: Horizontal, initial_primary: 360, min_primary: 220, min_secondary: 240, height: Fill },
	pane : Win.Ui.StackProps ?? { spacing: 8, padding: Axes({ x: 0, y: 4 }) },
	pane_heading : Win.Ui.TextProps ?? { style: BodyStrong },
	entry_rows : U32 ?? 12,
	empty_panel : Win.Ui.PanelProps ?? { surface: Inset, border: NoBorder, width: Fill, height: Fill, padding: 24, radius: 6 },
	empty_content : Win.Ui.StackProps ?? { spacing: 8, align: Center, justify: Center },
	empty_glyph : U32 ?? 32,
	empty_title : Win.Ui.TextProps ?? { style: BodyStrong, align: Center },
	empty_detail : Win.Ui.TextProps ?? { tone: SecondaryText, align: Center },
	status_width : U32 ?? 220,
	message_panel : Win.Ui.PanelProps ?? { surface: Elevated, border: Subtle, width: Fill, padding: Axes({ x: 16, y: 12 }), radius: 8 },
	note_panel : Win.Ui.PanelProps ?? { surface: Inset, border: Subtle, width: Fill, padding: 12, radius: 6 },
	message_row : Win.Ui.StackProps ?? { spacing: 12, align: Center },
	message_text : Win.Ui.StackProps ?? { spacing: 2 },
	message_glyph : U32 ?? 20,
	message_title : Win.Ui.TextProps ?? { style: BodyStrong },
	message_detail : Win.Ui.TextProps ?? { tone: SecondaryText },
	badge_glyph : U32 ?? 16,

	## The header card bakes `directory-header` once per size and scheme:
	## the card's ground, a soft accent wash and a faint lattice of nodes.
	header_strength : F32 ?? 0.9,
}.{
	teal : Win.Ui.Rgb
	teal = { red: 0, green: 112, blue: 132 }

	light : Win.Ui.Tokens
	light = {
		window: { red: 243, green: 246, blue: 249 },
		surface: { red: 233, green: 238, blue: 243 },
		text: { red: 20, green: 30, blue: 40 },
	}

	dark : Win.Ui.Tokens
	dark = {
		window: { red: 16, green: 21, blue: 27 },
		surface: { red: 26, green: 33, blue: 41 },
		text: { red: 225, green: 232, blue: 239 },
	}

	## The tone and glyph that mark how a step went.
	tone : [Informational, Positive, Warning, Critical] -> Win.Ui.SemanticTone
	tone = |severity| match severity {
		Informational => Accent
		Positive => Positive
		Warning => Warning
		Critical => Critical
	}

	glyph : [Informational, Positive, Warning, Critical] -> Win.Ui.Glyph
	glyph = |severity| match severity {
		Informational => Info
		Positive => Check
		Warning => Warning
		Critical => Error
	}

	## The window's appearance in the scheme the user chose.
	appearance : [FollowSystem, Light, Dark] -> Win.Ui.AppearanceProps
	appearance = |scheme| {
		scheme,
		accent: CustomAccent(DirectoryStyle.teal),
		palette: CustomPalette({ light: DirectoryStyle.light, dark: DirectoryStyle.dark }),
		corners: Rounded,
	}

	## The header card: an elevated card that shows its own shader.
	header : DirectoryStyle -> Win.Ui.PanelProps
	header = |style| {
		surface: ShaderSurface({
			shader: Win.asset("directory-header"),
			parameters: [
				{ name: "light_red", value: channel(DirectoryStyle.light.window.red) },
				{ name: "light_green", value: channel(DirectoryStyle.light.window.green) },
				{ name: "light_blue", value: channel(DirectoryStyle.light.window.blue) },
				{ name: "dark_red", value: channel(DirectoryStyle.dark.surface.red) },
				{ name: "dark_green", value: channel(DirectoryStyle.dark.surface.green) },
				{ name: "dark_blue", value: channel(DirectoryStyle.dark.surface.blue) },
				{ name: "accent_red", value: channel(DirectoryStyle.teal.red) },
				{ name: "accent_green", value: channel(DirectoryStyle.teal.green) },
				{ name: "accent_blue", value: channel(DirectoryStyle.teal.blue) },
				{ name: "strength", value: style.header_strength },
			],
		}),
		border: Subtle,
		width: Fill,
		padding: Axes({ x: 20, y: 16 }),
		radius: 8,
	}
}

## Shader colours are normalized sRGB channels.
channel : U8 -> F32
channel = |value| value.to_f32() / 255.F32

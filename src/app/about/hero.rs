use corsax_ui::theme::{
    font_size, mono_font, on_surface_variant, outline_variant, radius, surface_container_high,
    surface_low,
};
use nsh_base::theme;
use nsh_core::prelude::*;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(super) fn hero_card() -> impl IntoElement {
    view()
        .w_full()
        .aspect_square()
        .rounded(radius("radius-sheet", 16.0))
        .bg(surface_low)
        .border_1()
        .border_color(outline_variant)
        .p_4()
        .flex_col()
        .items_center()
        .justify_between()
        .text_center()
        .child(
            view()
                .flex_1()
                .min_h_0()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_3()
                .child(
                    view()
                        .w(px(144.0))
                        .h(px(144.0))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .rounded(px(24.0))
                        .shadow_lg()
                        .role(AccessibilityRole::Image)
                        .label("Corsax app icon")
                        .child(svg(asset!("icon.svg")).size(px(144.0))),
                )
                .child(
                    view()
                        .flex_col()
                        .items_center()
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    text("CORSAX")
                                        .text_size(font_size("text-headline-md", 22.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .uppercase()
                                        .letter_spacing(px(1.0))
                                        .text_color(move || theme().foreground),
                                )
                                .child(
                                    view()
                                        .h(px(20.0))
                                        .px(px(8.0))
                                        .flex_row()
                                        .items_center()
                                        .rounded_full()
                                        .bg(surface_container_high)
                                        .border_1()
                                        .border_color(outline_variant)
                                        .child(
                                            text(SharedString::from(format!("v{APP_VERSION}")))
                                                .font_family(mono_font())
                                                .text_size(font_size("text-mono-sm", 12.0))
                                                .text_color(move || theme().primary)
                                                .tabular_nums(),
                                        ),
                                ),
                        )
                        .child(
                            text("Modular proxy & tunnel client")
                                .text_size(font_size("text-body-md", 13.0))
                                .text_color(on_surface_variant),
                        ),
                ),
        )
        .child(
            view()
                .w_full()
                .flex_shrink_0()
                .grid()
                .grid_cols(3)
                .gap_2()
                .pt_3()
                .border_t_1()
                .border_color(outline_variant)
                .child(spec_cell(
                    "Protocol",
                    SharedString::from(format!("v{}", corsax_core::SDK_VERSION)),
                    false,
                ))
                .child(spec_cell("License", SharedString::from("Apache-2.0"), true))
                .child(spec_cell("Build", SharedString::from(build_arch()), false)),
        )
}

fn spec_cell(label: &'static str, value: SharedString, divider: bool) -> impl IntoElement {
    let mut cell = view().flex_col().items_center().gap(px(2.0));
    if divider {
        cell = cell.border_x(px(1.0)).border_color(outline_variant);
    }
    cell.child(
        text(label)
            .text_size(font_size("text-label-sm", 12.0))
            .text_color(on_surface_variant),
    )
    .child(
        text(value)
            .font_family(mono_font())
            .text_size(font_size("text-mono-sm", 12.0))
            .text_color(move || theme().foreground)
            .tabular_nums(),
    )
}

fn build_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

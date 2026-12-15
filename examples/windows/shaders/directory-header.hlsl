// fxc /T ps_5_0 /E main /Fo assets/directory-header.cso shaders/directory-header.hlsl
//
// The header card: the card's own ground with a soft accent wash from the
// upper left and a faint lattice of nodes on the right, like entries in a
// tree. The host fills `aspect` and `dark`; DirectoryStyle supplies the
// colours (normalized sRGB) and `strength` (0-1).

cbuffer Parameters : register(b0) {
    float aspect;
    float dark;
    float light_red;
    float light_green;
    float light_blue;
    float dark_red;
    float dark_green;
    float dark_blue;
    float accent_red;
    float accent_green;
    float accent_blue;
    float strength;
};

float4 main(float2 uv : TEXCOORD0) : SV_Target {
    float3 ground = lerp(float3(light_red, light_green, light_blue), float3(dark_red, dark_green, dark_blue), dark);
    float3 accent = float3(accent_red, accent_green, accent_blue);
    float2 at = float2(uv.x * aspect, uv.y);
    float reach = length(at) / max(0.9 * aspect, 0.001);
    float wash = exp(-reach * reach);
    float2 cell = frac(at * 9.0) - 0.5;
    float node = smoothstep(0.10, 0.06, length(cell)) * smoothstep(0.45 * aspect, aspect, at.x);
    float amount = saturate(strength) * lerp(0.20, 0.30, dark);
    float3 colour = lerp(ground, accent, saturate(amount * wash + amount * 0.6 * node));
    return float4(saturate(colour), 1.0);
}

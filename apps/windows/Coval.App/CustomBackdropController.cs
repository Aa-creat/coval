using Microsoft.UI.Composition;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Xaml;
using Windows.UI;
using WinRT;

namespace Coval.App;

/// <summary>
/// PublishTrimmed-safe system backdrop host that attaches MicaController / DesktopAcrylicController
/// directly to Window via ICompositionSupportsSystemBackdrop (zero XAML subclassing -> zero CCW trim).
/// Explicitly sets dark/light TintColor & FallbackColor so TintOpacity tuning works visibly and
/// unfocused windows fade to dark (in dark mode) or light (in light mode) instead of a white veil.
/// </summary>
internal sealed class TunableBackdropHost : IDisposable
{
    private readonly Window _window;
    private readonly SystemBackdropConfiguration _config = new();
    private MicaController? _mica;
    private DesktopAcrylicController? _acrylic;
    private string _currentMode = string.Empty;
    private float _lastTint = 0.25f;
    private float _lastLum = 0.55f;
    private ElementTheme _lastTheme = ElementTheme.Default;
    private FrameworkElement? _hookedRoot;

    public TunableBackdropHost(Window window)
    {
        _window = window;
        _config.IsInputActive = true;
        _window.Activated += OnWindowActivated;
    }

    public void Apply(string mode, float tintOpacity, float luminosityOpacity, ElementTheme theme)
    {
        _lastTint = Math.Clamp(tintOpacity, 0f, 1f);
        _lastLum = Math.Clamp(luminosityOpacity, 0f, 1f);
        _lastTheme = theme;
        EnsureThemeHook();

        bool isDark = ResolveIsDark(theme);
        _config.Theme = isDark ? SystemBackdropTheme.Dark : SystemBackdropTheme.Light;
        Color tintColor = isDark
            ? (mode == "acrylic" ? Color.FromArgb(255, 32, 32, 32) : Color.FromArgb(255, 24, 24, 24))
            : Color.FromArgb(255, 243, 243, 243);
        Color fallbackColor = isDark
            ? Color.FromArgb(255, 32, 32, 32)
            : Color.FromArgb(255, 243, 243, 243);

        if (mode == _currentMode)
        {
            if (_acrylic is not null)
            {
                _acrylic.TintColor = tintColor;
                _acrylic.FallbackColor = fallbackColor;
                _acrylic.TintOpacity = _lastTint;
                _acrylic.LuminosityOpacity = _lastLum;
                _acrylic.SetSystemBackdropConfiguration(_config);
                return;
            }
            if (_mica is not null)
            {
                _mica.TintColor = tintColor;
                _mica.FallbackColor = fallbackColor;
                _mica.TintOpacity = _lastTint;
                _mica.LuminosityOpacity = _lastLum;
                _mica.SetSystemBackdropConfiguration(_config);
                return;
            }
        }

        DisposeControllers();
        _currentMode = mode;
        var target = _window.As<ICompositionSupportsSystemBackdrop>();

        if (mode == "acrylic" && DesktopAcrylicController.IsSupported())
        {
            _acrylic = new DesktopAcrylicController
            {
                TintColor = tintColor,
                FallbackColor = fallbackColor,
                TintOpacity = _lastTint,
                LuminosityOpacity = _lastLum
            };
            _acrylic.AddSystemBackdropTarget(target);
            _acrylic.SetSystemBackdropConfiguration(_config);
        }
        else if (MicaController.IsSupported())
        {
            _mica = new MicaController
            {
                Kind = mode == "mica_alt" ? MicaKind.BaseAlt : MicaKind.Base,
                TintColor = tintColor,
                FallbackColor = fallbackColor,
                TintOpacity = _lastTint,
                LuminosityOpacity = _lastLum
            };
            _mica.AddSystemBackdropTarget(target);
            _mica.SetSystemBackdropConfiguration(_config);
        }
    }

    private void EnsureThemeHook()
    {
        if (_window.Content is FrameworkElement fe && !ReferenceEquals(fe, _hookedRoot))
        {
            if (_hookedRoot is not null) _hookedRoot.ActualThemeChanged -= OnActualThemeChanged;
            _hookedRoot = fe;
            _hookedRoot.ActualThemeChanged += OnActualThemeChanged;
        }
    }

    private void OnActualThemeChanged(FrameworkElement sender, object args)
    {
        if (_lastTheme == ElementTheme.Default && !string.IsNullOrEmpty(_currentMode))
        {
            Apply(_currentMode, _lastTint, _lastLum, _lastTheme);
        }
    }

    private bool ResolveIsDark(ElementTheme theme) => theme switch
    {
        ElementTheme.Dark => true,
        ElementTheme.Light => false,
        _ => (_window.Content as FrameworkElement)?.ActualTheme == ElementTheme.Dark
    };

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        _config.IsInputActive = args.WindowActivationState != WindowActivationState.Deactivated;
    }

    private void DisposeControllers()
    {
        _acrylic?.Dispose();
        _acrylic = null;
        _mica?.Dispose();
        _mica = null;
    }

    public void Dispose()
    {
        _window.Activated -= OnWindowActivated;
        if (_hookedRoot is not null)
        {
            _hookedRoot.ActualThemeChanged -= OnActualThemeChanged;
            _hookedRoot = null;
        }
        DisposeControllers();
    }
}

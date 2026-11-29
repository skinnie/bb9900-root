import net.rim.device.api.ui.*;
import net.rim.device.api.ui.component.*;
import net.rim.device.api.ui.container.*;

public class Hello extends UiApplication {
    public static void main(String[] args) {
        new Hello().enterEventDispatcher();
    }
    Hello() {
        pushScreen(new MainScreen() {
            {
                setTitle("Hello BB");
                add(new RichTextField("Hello from unsigned code!\n\nIf you see this, unsigned apps CAN run."));
                add(new SeparatorField());
                add(new RichTextField("Next: test which APIs need signing."));
            }
        });
    }
}
